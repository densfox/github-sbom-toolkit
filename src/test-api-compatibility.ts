import fs from "fs";
import os from "os";
import path from "path";
import { SbomCollector } from "./sbomCollector.js";
import { writeOne } from "./serialization.js";

type MockResponse = { status: number; data: unknown; headers: Record<string, string> };
type MockOctokit = { request(route: string, parameters: Record<string, unknown>): Promise<MockResponse> };

function setMock(collector: SbomCollector, mock: MockOctokit) {
  (collector as unknown as { octokit: MockOctokit }).octokit = mock;
}

async function testFailureClassifications() {
  const mock: MockOctokit = {
    async request(route, parameters) {
      if (route === "GET /orgs/{org}/repos") {
        return {
          status: 200,
          data: [{ name: "forbidden" }, { name: "disabled" }, { name: "unavailable" }],
          headers: {}
        };
      }
      if (route === "GET /repos/{owner}/{repo}/dependency-graph/sbom") {
        const repo = String(parameters.repo);
        if (repo === "forbidden") throw Object.assign(new Error("Sensitive authorization details"), { status: 403 });
        if (repo === "disabled") throw Object.assign(new Error("Dependency graph is disabled"), { status: 404 });
        throw Object.assign(new Error("Temporary GitHub failure"), {
          status: 500,
          request: { request: { retryCount: 3 } }
        });
      }
      throw new Error(`Unexpected route: ${route}`);
    }
  };
  const collector = new SbomCollector({
    token: undefined,
    org: "example-org",
    syncSboms: true,
    ghes: true,
    quiet: true,
    lightDelayMs: 0,
    delayMsBetweenRepos: 0
  });
  setMock(collector, mock);
  const results = await collector.collect();
  const failures = new Map(collector.getSummary().failures.map(failure => [failure.repository, failure]));
  if (failures.get("example-org/forbidden")?.category !== "authorization") throw new Error("403 failure classification is incorrect");
  if (failures.get("example-org/disabled")?.category !== "dependency_graph_unavailable") throw new Error("404 failure classification is incorrect");
  const unavailable = failures.get("example-org/unavailable");
  if (unavailable?.category !== "github_api" || unavailable.httpStatus !== 500 || unavailable.retryCount !== 3) {
    throw new Error("Retried 5xx failure metadata is incorrect");
  }
  if (results.some(result => result.error?.includes("Sensitive") || result.error?.includes("Temporary"))) {
    throw new Error("Raw API failure details leaked into repository results");
  }
}

async function testSingleRepositoryAndWrapperCompatibility() {
  let metadataRequests = 0;
  let listRequests = 0;
  const mock: MockOctokit = {
    async request(route): Promise<MockResponse> {
      if (route === "GET /orgs/{org}/repos") {
        listRequests++;
        throw new Error("Single-repository sync must not list the organization");
      }
      if (route === "GET /repos/{owner}/{repo}") {
        metadataRequests++;
        return { status: 200, data: { name: "Demo-Repo", default_branch: "main" }, headers: {} };
      }
      if (route === "GET /repos/{owner}/{repo}/dependency-graph/sbom/generate-report") {
        return {
          status: 201,
          data: { sbom_url: "https://api.github.com/repos/Example-Org/Demo-Repo/dependency-graph/sbom/fetch-report/test-uuid" },
          headers: {}
        };
      }
      if (route === "GET /repos/{owner}/{repo}/dependency-graph/sbom/fetch-report/{sbom_uuid}") {
        return {
          status: 200,
          data: {
            sbom: {
              spdxVersion: "SPDX-2.3",
              dataLicense: "CC0-1.0",
              packages: [{ name: "chalk", version: "5.6.1", purl: "pkg:npm/chalk@5.6.1" }]
            }
          },
          headers: { etag: "wrapper-test" }
        };
      }
      throw new Error(`Unexpected route: ${route}`);
    }
  };
  const collector = new SbomCollector({
    token: undefined,
    repo: "Example-Org/Demo-Repo",
    syncSboms: true,
    quiet: true,
    lightDelayMs: 0,
    delayMsBetweenRepos: 0,
    sbomPollIntervalMs: 0
  });
  setMock(collector, mock);
  const results = await collector.collect();
  if (metadataRequests !== 1 || listRequests !== 0 || results.length !== 1 || results[0].repo !== "Example-Org/Demo-Repo") {
    throw new Error("Single-repository sync did not preserve owner/repository scope");
  }

  const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), "sbom-wrapper-test-"));
  try {
    writeOne(results[0], { outDir: cacheDir });
    const filePath = path.join(cacheDir, "example-org", "demo-repo", "sbom.json");
    const wrapper = JSON.parse(fs.readFileSync(filePath, "utf8")) as Record<string, unknown>;
    if (wrapper.repo !== "Example-Org/Demo-Repo" || wrapper.org !== "Example-Org" || !Array.isArray(wrapper.packages)) {
      throw new Error("Cached SBOM wrapper fields are incompatible");
    }
    const spdx = wrapper.sbom as { spdxVersion?: string; packages?: unknown[] } | undefined;
    if (spdx?.spdxVersion !== "SPDX-2.3" || !Array.isArray(spdx.packages) || wrapper.etag !== "wrapper-test") {
      throw new Error("Cached SPDX payload is incompatible");
    }
  } finally {
    fs.rmSync(cacheDir, { recursive: true, force: true });
  }
}

async function main() {
  await testFailureClassifications();
  await testSingleRepositoryAndWrapperCompatibility();
  process.stdout.write("API compatibility tests passed.\n");
}

main().catch(error => {
  console.error(error);
  process.exit(1);
});
