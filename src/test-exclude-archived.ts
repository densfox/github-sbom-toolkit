import fs from "fs";
import os from "os";
import path from "path";
import { SbomCollector } from "./sbomCollector.js";

type MockResponse = { status: number; data: unknown; headers: Record<string, string> };
type MockOctokit = { request(route: string, parameters: Record<string, unknown>): Promise<MockResponse> };

const repos = [
  { name: "active-repo", archived: false, default_branch: "main" },
  { name: "archived-repo", archived: true, default_branch: "main" }
];

function makeMockOctokit() {
  const sbomRequests: string[] = [];
  const mock: MockOctokit = {
    async request(route, parameters) {
      if (route === "GET /orgs/{org}/repos") return { status: 200, data: repos, headers: {} };
      if (route === "GET /repos/{owner}/{repo}") {
        const repo = repos.find(item => item.name === parameters.repo);
        if (!repo) throw new Error(`Unknown repository: ${parameters.repo}`);
        return { status: 200, data: repo, headers: {} };
      }
      if (route === "GET /repos/{owner}/{repo}/dependency-graph/sbom") {
        sbomRequests.push(String(parameters.repo));
        return {
          status: 200,
          data: {
            sbom: {
              spdxVersion: "SPDX-2.3",
              packages: [{ name: "chalk", version: "5.6.1", purl: "pkg:npm/chalk@5.6.1" }]
            }
          },
          headers: {}
        };
      }
      throw new Error(`Unexpected route: ${route}`);
    }
  };
  return { mock, sbomRequests };
}

async function collect(options: { excludeArchived: boolean; repo?: string; cacheDir?: string }) {
  const { mock, sbomRequests } = makeMockOctokit();
  const collector = new SbomCollector({
    token: undefined,
    org: options.repo ? undefined : "example-org",
    repo: options.repo,
    syncSboms: true,
    ghes: true,
    quiet: true,
    lightDelayMs: 0,
    delayMsBetweenRepos: 0,
    loadFromDir: options.cacheDir,
    excludeArchived: options.excludeArchived
  });
  (collector as unknown as { octokit: MockOctokit }).octokit = mock;
  const sboms = await collector.collect();
  return { collector, sboms, sbomRequests };
}

async function testDefaultIncludesArchived() {
  const result = await collect({ excludeArchived: false });
  if (result.collector.getSummary().repositoryCount !== 2 || result.sbomRequests.length !== 2) {
    throw new Error("Expected archived repositories to be included by default");
  }
}

async function testExcludesArchivedBeforeFetch() {
  const result = await collect({ excludeArchived: true });
  if (result.collector.getSummary().repositoryCount !== 1) throw new Error("Expected one scheduled repository");
  if (result.sbomRequests.join(",") !== "active-repo") throw new Error("Archived repository reached SBOM collection");
  if (result.sboms.some(sbom => sbom.repo.endsWith("/archived-repo"))) throw new Error("Archived repository produced an SBOM");
}

async function testExplicitArchivedRepoIsExcluded() {
  const result = await collect({ excludeArchived: true, repo: "example-org/archived-repo" });
  if (result.collector.getSummary().repositoryCount !== 0 || result.sbomRequests.length !== 0) {
    throw new Error("Explicit archived repository reached SBOM collection");
  }
}

async function testCachedArchivedSbomIsRetained() {
  const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), "sbom-archived-test-"));
  const fileDir = path.join(cacheDir, "example-org", "archived-repo");
  const filePath = path.join(fileDir, "sbom.json");
  fs.mkdirSync(fileDir, { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify({
    repo: "example-org/archived-repo",
    org: "example-org",
    retrievedAt: "2026-01-01T00:00:00Z",
    packages: []
  }));

  try {
    const result = await collect({ excludeArchived: true, cacheDir });
    if (!fs.existsSync(filePath)) throw new Error("Cached archived SBOM was deleted");
    if (!result.sboms.some(sbom => sbom.repo === "example-org/archived-repo")) {
      throw new Error("Cached archived SBOM was removed from collection results");
    }
  } finally {
    fs.rmSync(cacheDir, { recursive: true, force: true });
  }
}

async function main() {
  await testDefaultIncludesArchived();
  await testExcludesArchivedBeforeFetch();
  await testExplicitArchivedRepoIsExcluded();
  await testCachedArchivedSbomIsRetained();
  process.stdout.write("Exclude archived tests passed.\n");
}

main().catch(error => {
  console.error(error);
  process.exit(1);
});
