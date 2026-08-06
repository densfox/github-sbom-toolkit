import fs from "fs";
import os from "os";
import path from "path";
import { SbomCollector } from "./sbomCollector.js";
import { readAll, writeOne } from "./serialization.js";
import type { RepositorySbom } from "./types.js";

type MockResponse = { status: number; data: unknown; headers: Record<string, string> };
type MockOctokit = { request(route: string, parameters: Record<string, unknown>): Promise<MockResponse> };

function validSbom(repo: string, version: string, retrievedAt = "2026-01-01T00:00:00Z"): RepositorySbom {
  const pkg = { name: "chalk", version, purl: `pkg:npm/chalk@${version}` };
  return {
    repo,
    org: repo.split("/")[0],
    retrievedAt,
    repoPushedAt: "2026-01-01T00:00:00Z",
    sbom: { spdxVersion: "SPDX-2.3", packages: [pkg] },
    packages: [pkg]
  };
}

function makeCollector(cacheDir: string, mock: MockOctokit) {
  const collector = new SbomCollector({
    token: undefined,
    org: "example-org",
    syncSboms: true,
    ghes: true,
    quiet: true,
    loadFromDir: cacheDir,
    lightDelayMs: 0,
    delayMsBetweenRepos: 0
  });
  (collector as unknown as { octokit: MockOctokit }).octokit = mock;
  return collector;
}

function mockFor(repo: string, sbomResponse?: MockResponse): MockOctokit {
  return {
    async request(route) {
      if (route === "GET /orgs/{org}/repos") {
        return {
          status: 200,
          data: [{ name: repo, pushed_at: "2026-02-01T00:00:00Z" }],
          headers: {}
        };
      }
      if (route === "GET /repos/{owner}/{repo}/dependency-graph/sbom") {
        if (!sbomResponse) throw new Error("Dependency graph unavailable");
        return sbomResponse;
      }
      throw new Error(`Unexpected route: ${route}`);
    }
  };
}

async function testFailedRefreshPreservesBaseline() {
  const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), "sbom-refresh-test-"));
  try {
    const baseline = validSbom("example-org/demo-repo", "1.0.0");
    writeOne(baseline, { outDir: cacheDir });
    const filePath = path.join(cacheDir, "example-org", "demo-repo", "sbom.json");
    const originalContents = fs.readFileSync(filePath, "utf8");

    const collector = makeCollector(cacheDir, mockFor("demo-repo", {
      status: 200,
      data: { sbom: { spdxVersion: "SPDX-2.3", packages: "invalid" } },
      headers: {}
    }));
    const results = await collector.collect();
    if (results.length !== 1 || results[0].packages[0]?.version !== "1.0.0" || results[0].error) {
      throw new Error("Failed refresh did not preserve the last successful SBOM");
    }
    if (collector.getSummary().failedCount !== 1) throw new Error("Failed refresh was not reported as a failure");
    if (fs.readFileSync(filePath, "utf8") !== originalContents) throw new Error("Failed refresh modified the cache file");
  } finally {
    fs.rmSync(cacheDir, { recursive: true, force: true });
  }
}

async function testNewRepositoryFailureDoesNotCreateCache() {
  const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), "sbom-new-failure-test-"));
  try {
    const collector = makeCollector(cacheDir, mockFor("new-repo"));
    await collector.collect();
    if (fs.existsSync(path.join(cacheDir, "example-org", "new-repo", "sbom.json"))) {
      throw new Error("API failure was written as sbom.json");
    }
  } finally {
    fs.rmSync(cacheDir, { recursive: true, force: true });
  }
}

function testAtomicWriteFailurePreservesFile() {
  const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), "sbom-atomic-test-"));
  const originalRename = fs.renameSync;
  try {
    writeOne(validSbom("example-org/demo-repo", "1.0.0"), { outDir: cacheDir });
    const filePath = path.join(cacheDir, "example-org", "demo-repo", "sbom.json");
    const originalContents = fs.readFileSync(filePath, "utf8");
    fs.renameSync = () => { throw new Error("injected rename failure"); };

    let failed = false;
    try {
      writeOne(validSbom("example-org/demo-repo", "2.0.0"), { outDir: cacheDir });
    } catch (error) {
      failed = (error as Error).message === "injected rename failure";
    }
    if (!failed) throw new Error("Atomic write failure was not surfaced");
    if (fs.readFileSync(filePath, "utf8") !== originalContents) throw new Error("Atomic write failure damaged the previous cache");
    if (fs.readdirSync(path.dirname(filePath)).some(name => name.endsWith(".tmp"))) throw new Error("Atomic write left a temporary file");
  } finally {
    fs.renameSync = originalRename;
    fs.rmSync(cacheDir, { recursive: true, force: true });
  }
}

function testAtomicWritePreservesPermissions() {
  if (process.platform === "win32") return;
  const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), "sbom-mode-test-"));
  try {
    writeOne(validSbom("example-org/demo-repo", "1.0.0"), { outDir: cacheDir });
    const filePath = path.join(cacheDir, "example-org", "demo-repo", "sbom.json");
    fs.chmodSync(filePath, 0o600);

    writeOne(validSbom("example-org/demo-repo", "2.0.0"), { outDir: cacheDir });
    if ((fs.statSync(filePath).mode & 0o777) !== 0o600) {
      throw new Error("Atomic cache replacement did not preserve file permissions");
    }
  } finally {
    fs.rmSync(cacheDir, { recursive: true, force: true });
  }
}

function testInvalidRetrievedAtIsIgnored() {
  const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), "sbom-date-test-"));
  try {
    const invalidDir = path.join(cacheDir, "first");
    const validDir = path.join(cacheDir, "second");
    fs.mkdirSync(invalidDir);
    fs.mkdirSync(validDir);
    fs.writeFileSync(path.join(invalidDir, "sbom.json"), JSON.stringify(
      validSbom("example-org/demo-repo", "1.0.0", "not-a-date")
    ));
    fs.writeFileSync(path.join(validDir, "sbom.json"), JSON.stringify(
      validSbom("example-org/demo-repo", "2.0.0", "2026-02-01T00:00:00Z")
    ));

    const loaded = readAll(cacheDir);
    if (loaded.length !== 1 || loaded[0].packages[0]?.version !== "2.0.0") {
      throw new Error("Invalid retrievedAt value prevented selection of a valid cache entry");
    }
  } finally {
    fs.rmSync(cacheDir, { recursive: true, force: true });
  }
}

function testCaseVariantsUseOnePath() {
  const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), "sbom-case-test-"));
  try {
    const mixedDir = path.join(cacheDir, "Example-Org", "Demo-Repo");
    fs.mkdirSync(mixedDir, { recursive: true });
    fs.writeFileSync(path.join(mixedDir, "sbom.json"), JSON.stringify(validSbom("Example-Org/Demo-Repo", "1.0.0")));

    writeOne(validSbom("example-org/demo-repo", "2.0.0", "2026-02-01T00:00:00Z"), { outDir: cacheDir });
    const orgDirs = fs.readdirSync(cacheDir);
    const repoDirs = fs.readdirSync(path.join(cacheDir, orgDirs[0]));
    if (orgDirs.length !== 1 || repoDirs.length !== 1) throw new Error("Case variant created a second cache path");
    const loaded = readAll(cacheDir);
    if (loaded.length !== 1 || loaded[0].packages[0]?.version !== "2.0.0") throw new Error("Case-insensitive cache update was not readable");
  } finally {
    fs.rmSync(cacheDir, { recursive: true, force: true });
  }
}

async function testCacheWriteFailureIsReported() {
  const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), "sbom-write-report-test-"));
  const originalRename = fs.renameSync;
  const payload = validSbom("example-org/demo-repo", "2.0.0").sbom;
  try {
    fs.renameSync = () => { throw new Error("injected cache failure"); };
    const collector = makeCollector(cacheDir, mockFor("demo-repo", {
      status: 200,
      data: { sbom: payload },
      headers: {}
    }));
    const results = await collector.collect();
    if (results[0]?.error || results[0]?.packages[0]?.version !== "2.0.0") throw new Error("Successful fetch became unusable after cache failure");
    if (collector.getSummary().failedCount !== 1 || collector.getSummary().successCount !== 0) {
      throw new Error("Cache write failure was not reflected in the collection summary");
    }
    if (!collector.getDecisions()["example-org/demo-repo"]?.includes("Failed to write SBOM cache")) {
      throw new Error("Cache write failure details were not surfaced");
    }
  } finally {
    fs.renameSync = originalRename;
    fs.rmSync(cacheDir, { recursive: true, force: true });
  }
}

async function main() {
  await testFailedRefreshPreservesBaseline();
  await testNewRepositoryFailureDoesNotCreateCache();
  testAtomicWriteFailurePreservesFile();
  testAtomicWritePreservesPermissions();
  testInvalidRetrievedAtIsIgnored();
  testCaseVariantsUseOnePath();
  await testCacheWriteFailureIsReported();
  process.stdout.write("Cache integrity tests passed.\n");
}

main().catch(error => {
  console.error(error);
  process.exit(1);
});
