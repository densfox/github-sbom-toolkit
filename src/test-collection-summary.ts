import fs from "fs";
import os from "os";
import path from "path";
import { writeCollectionSummary } from "./collectionSummary.js";
import { SbomCollector } from "./sbomCollector.js";

type MockResponse = { status: number; data: unknown; headers: Record<string, string> };
type MockOctokit = { request(route: string, parameters: Record<string, unknown>): Promise<MockResponse> };

async function testCollectionSummary() {
  const sensitiveUrl = "https://github.com/orgs/example-org/sso?authorization_request=secret-token";
  const mock: MockOctokit = {
    async request(route, parameters) {
      if (route === "GET /orgs/{org}/repos") {
        return {
          status: 200,
          data: [
            { name: "active-repo", archived: false },
            { name: "blocked-repo", archived: false },
            { name: "archived-repo", archived: true }
          ],
          headers: {}
        };
      }
      if (route === "GET /repos/{owner}/{repo}/dependency-graph/sbom") {
        if (parameters.repo === "blocked-repo") {
          throw Object.assign(new Error("Resource protected by organization policy"), {
            status: 403,
            response: { headers: { "x-github-sso": `required; url=${sensitiveUrl}` } }
          });
        }
        return {
          status: 200,
          data: { sbom: { spdxVersion: "SPDX-2.3", packages: [] } },
          headers: {}
        };
      }
      throw new Error(`Unexpected route: ${route}`);
    }
  };

  const collector = new SbomCollector({
    token: undefined,
    org: "example-org",
    syncSboms: true,
    ghes: true,
    excludeArchived: true,
    quiet: true,
    lightDelayMs: 0,
    delayMsBetweenRepos: 0
  });
  (collector as unknown as { octokit: MockOctokit }).octokit = mock;
  const results = await collector.collect();
  const summary = collector.getSummary();

  if (summary.repositoryCount !== 2 || summary.successCount !== 1 || summary.failedCount !== 1) {
    throw new Error("Collection result counts are incorrect");
  }
  if (summary.skippedCount !== 0 || summary.archivedSkippedCount !== 1) {
    throw new Error("Collection skip counts are incorrect");
  }
  const failure = summary.failures[0];
  if (summary.failures.length !== 1 || failure.repository !== "example-org/blocked-repo" ||
      failure.category !== "saml_required" || failure.httpStatus !== 403 || failure.retryCount !== 0 || failure.timedOut) {
    throw new Error("SAML failure was not classified correctly");
  }
  const blockedResult = results.find(result => result.repo === "example-org/blocked-repo");
  if (!blockedResult?.error || blockedResult.error.includes("http") || blockedResult.error.includes("secret-token")) {
    throw new Error("Repository failure text was not sanitized");
  }

  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), "sbom-summary-test-"));
  const reportPath = path.join(reportDir, "nested", "summary.json");
  try {
    writeCollectionSummary(reportPath, summary);
    const raw = fs.readFileSync(reportPath, "utf8");
    const report = JSON.parse(raw) as Record<string, unknown>;
    if (report.schemaVersion !== 1) throw new Error("Summary schema version is missing");
    if (raw.includes(sensitiveUrl) || raw.includes("secret-token") || raw.includes("authorization_request")) {
      throw new Error("Summary report leaked sensitive failure data");
    }
    if (process.platform !== "win32") {
      fs.chmodSync(reportPath, 0o600);
      writeCollectionSummary(reportPath, summary);
      if ((fs.statSync(reportPath).mode & 0o777) !== 0o600) {
        throw new Error("Summary replacement did not preserve file permissions");
      }
    }
  } finally {
    fs.rmSync(reportDir, { recursive: true, force: true });
  }
}

async function testRepositoryListingFailure() {
  const sensitiveUrl = "https://github.com/orgs/example-org/sso?authorization_request=secret-token";
  const mock: MockOctokit = {
    async request(route) {
      if (route === "GET /orgs/{org}/repos") {
        throw Object.assign(new Error(`Organization access requires SSO: ${sensitiveUrl}`), {
          status: 403,
          response: { headers: { "x-github-sso": `required; url=${sensitiveUrl}` } }
        });
      }
      throw new Error(`Unexpected route: ${route}`);
    }
  };
  const collector = new SbomCollector({
    token: undefined,
    org: "example-org",
    syncSboms: true,
    quiet: true,
    lightDelayMs: 0
  });
  (collector as unknown as { octokit: MockOctokit }).octokit = mock;

  let errorMessage = "";
  try {
    await collector.collect();
  } catch (error) {
    errorMessage = (error as Error).message;
  }

  const summary = collector.getSummary();
  const failure = summary.failures[0];
  if (!errorMessage || errorMessage.includes("secret-token") || errorMessage.includes("authorization_request")) {
    throw new Error(`Expected a sanitized repository-listing failure, got: ${errorMessage}`);
  }
  if (summary.failedCount !== 1 || summary.successCount !== 0 || summary.finishedAt === undefined ||
      failure?.repository !== "example-org/*" || failure.category !== "saml_required") {
    throw new Error(`Repository-listing failure was not reported correctly: ${JSON.stringify(summary)}`);
  }
}

async function testEnterpriseListingFailure() {
  const sensitiveUrl = "https://github.com/orgs/example-org/sso?authorization_request=secret-token";
  const mock: MockOctokit = {
    async request(route) {
      if (route === "GET /enterprises/{enterprise}/orgs") {
        throw Object.assign(new Error(`Enterprise access requires SSO: ${sensitiveUrl}`), {
          status: 403,
          response: { headers: { "x-github-sso": `required; url=${sensitiveUrl}` } }
        });
      }
      throw new Error(`Unexpected route: ${route}`);
    }
  };
  const collector = new SbomCollector({ token: undefined, enterprise: "example-enterprise", syncSboms: true, quiet: true });
  (collector as unknown as { octokit: MockOctokit }).octokit = mock;

  const errorMessage = await collectError(collector);
  assertDiscoveryFailure(collector, errorMessage, "example-enterprise/*", 0);
}

async function testSingleRepositoryMetadataFailure() {
  const sensitiveUrl = "https://github.com/orgs/example-org/sso?authorization_request=secret-token";
  const mock: MockOctokit = {
    async request(route) {
      if (route === "GET /repos/{owner}/{repo}") {
        throw Object.assign(new Error(`Repository access requires SSO: ${sensitiveUrl}`), {
          status: 403,
          response: { headers: { "x-github-sso": `required; url=${sensitiveUrl}` } }
        });
      }
      throw new Error(`Unexpected route: ${route}`);
    }
  };
  const collector = new SbomCollector({ token: undefined, repo: "example-org/demo-repo", syncSboms: true, quiet: true, lightDelayMs: 0 });
  (collector as unknown as { octokit: MockOctokit }).octokit = mock;

  const errorMessage = await collectError(collector);
  assertDiscoveryFailure(collector, errorMessage, "example-org/demo-repo", 1);
}

async function collectError(collector: SbomCollector): Promise<string> {
  try {
    await collector.collect();
    return "";
  } catch (error) {
    return (error as Error).message;
  }
}

function assertDiscoveryFailure(collector: SbomCollector, errorMessage: string, scope: string, repositoryCount: number) {
  const summary = collector.getSummary();
  const failure = summary.failures[0];
  if (!errorMessage || errorMessage.includes("secret-token") || errorMessage.includes("authorization_request")) {
    throw new Error(`Expected a sanitized discovery failure, got: ${errorMessage}`);
  }
  if (summary.repositoryCount !== repositoryCount || summary.failedCount !== 1 || summary.successCount !== 0 ||
      summary.finishedAt === undefined || failure?.repository !== scope || failure.category !== "saml_required") {
    throw new Error(`Discovery failure was not reported correctly: ${JSON.stringify(summary)}`);
  }
}

async function testSkippedRepositoryIsNotSuccessful() {
  const mock: MockOctokit = {
    async request(route) {
      if (route === "GET /orgs/{org}/repos") {
        return { status: 200, data: [{ name: "cached-repo", pushed_at: "2026-01-01T00:00:00Z" }], headers: {} };
      }
      throw new Error(`Unexpected route: ${route}`);
    }
  };
  const collector = new SbomCollector({
    token: undefined,
    org: "example-org",
    syncSboms: true,
    quiet: true,
    lightDelayMs: 0
  });
  (collector as unknown as { octokit: MockOctokit; baselineMap: Map<string, unknown> }).octokit = mock;
  (collector as unknown as { baselineMap: Map<string, unknown> }).baselineMap.set("example-org/cached-repo", {
    repo: "example-org/cached-repo",
    org: "example-org",
    retrievedAt: "2026-01-02T00:00:00Z",
    repoPushedAt: "2026-01-01T00:00:00Z",
    packages: []
  });

  await collector.collect();
  const summary = collector.getSummary();
  if (summary.repositoryCount !== 1 || summary.skippedCount !== 1 || summary.successCount !== 0 || summary.failedCount !== 0) {
    throw new Error(`Skipped repository counts overlap: ${JSON.stringify(summary)}`);
  }
}

async function main() {
  await testCollectionSummary();
  await testRepositoryListingFailure();
  await testEnterpriseListingFailure();
  await testSingleRepositoryMetadataFailure();
  await testSkippedRepositoryIsNotSuccessful();
  process.stdout.write("Collection summary tests passed.\n");
}

main().catch(error => {
  console.error(error);
  process.exit(1);
});
