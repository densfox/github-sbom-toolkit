import fs from "fs";
import os from "os";
import path from "path";
import { writeCollectionSummary } from "./collectionSummary.js";
import { SbomCollector } from "./sbomCollector.js";

type MockResponse = { status: number; data: unknown; headers: Record<string, string> };
type MockOctokit = { request(route: string, parameters: Record<string, unknown>): Promise<MockResponse> };

async function main() {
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
  } finally {
    fs.rmSync(reportDir, { recursive: true, force: true });
  }

  process.stdout.write("Collection summary tests passed.\n");
}

main().catch(error => {
  console.error(error);
  process.exit(1);
});
