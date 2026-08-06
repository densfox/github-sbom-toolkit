import { SbomCollector } from "./sbomCollector.js";

type MockResponse = { status: number; data: unknown; headers: Record<string, string> };
type MockOctokit = { request(route: string, parameters: Record<string, unknown>): Promise<MockResponse> };

const sbomPayload = {
  sbom: {
    spdxVersion: "SPDX-2.3",
    dataLicense: "CC0-1.0",
    name: "example-org/example-repo",
    packages: [
      { name: "chalk", version: "5.6.1", purl: "pkg:npm/chalk@5.6.1" }
    ]
  }
};

function collectorWith(mock: MockOctokit, options: { ghes?: boolean; pollTimeout?: number; overallTimeout?: number; concurrency?: number } = {}) {
  const collector = new SbomCollector({
    token: undefined,
    org: "example-org",
    syncSboms: true,
    quiet: true,
    ghes: options.ghes ?? false,
    lightDelayMs: 0,
    delayMsBetweenRepos: 0,
    sbomPollIntervalMs: 0,
    sbomPollTimeoutMs: options.pollTimeout ?? 1000,
    sbomOverallTimeoutMs: options.overallTimeout ?? 5000,
    concurrency: options.concurrency ?? 5
  });
  (collector as unknown as { octokit: MockOctokit }).octokit = mock;
  return collector;
}

function repoListResponse(): MockResponse {
  return {
    status: 200,
    data: [{ name: "example-repo", default_branch: "main", pushed_at: "2026-08-01T00:00:00Z" }],
    headers: {}
  };
}

async function testAsyncPolling() {
  let polls = 0;
  const mock: MockOctokit = {
    async request(route) {
      if (route === "GET /orgs/{org}/repos") return repoListResponse();
      if (route === "GET /repos/{owner}/{repo}/dependency-graph/sbom/generate-report") {
        return {
          status: 201,
          data: { sbom_url: "https://api.github.com/repos/example-org/example-repo/dependency-graph/sbom/fetch-report/report-uuid" },
          headers: {}
        };
      }
      if (route === "GET /repos/{owner}/{repo}/dependency-graph/sbom/fetch-report/{sbom_uuid}") {
        polls++;
        if (polls < 3) return { status: 202, data: {}, headers: { "retry-after": "0" } };
        return { status: 200, data: sbomPayload, headers: { etag: "test-etag" } };
      }
      throw new Error(`Unexpected route: ${route}`);
    }
  };

  const collector = collectorWith(mock);
  const results = await collector.collect();
  if (polls !== 3) throw new Error(`Expected 3 poll requests, got ${polls}`);
  if (results.length !== 1 || results[0].error) throw new Error(`Expected one successful SBOM result: ${results[0]?.error}`);
  if (results[0].packages.length !== 1) throw new Error("Expected downloaded packages to be preserved");
  if (results[0].etag !== "test-etag") throw new Error("Expected final response ETag to be preserved");
}

async function testImmediateCompletion() {
  let polls = 0;
  const mock: MockOctokit = {
    async request(route) {
      if (route === "GET /orgs/{org}/repos") return repoListResponse();
      if (route === "GET /repos/{owner}/{repo}/dependency-graph/sbom/generate-report") {
        return {
          status: 201,
          data: { sbom_url: "https://api.github.com/repos/example-org/example-repo/dependency-graph/sbom/fetch-report/report-uuid" },
          headers: {}
        };
      }
      if (route === "GET /repos/{owner}/{repo}/dependency-graph/sbom/fetch-report/{sbom_uuid}") {
        polls++;
        return { status: 200, data: sbomPayload, headers: {} };
      }
      throw new Error(`Unexpected route: ${route}`);
    }
  };

  const results = await collectorWith(mock).collect();
  if (polls !== 1) throw new Error(`Expected immediate completion after one poll, got ${polls}`);
  if (results[0]?.error) throw new Error(`Expected immediate completion to succeed: ${results[0].error}`);
}

async function testPollingTimeout() {
  const mock: MockOctokit = {
    async request(route) {
      if (route === "GET /orgs/{org}/repos") return repoListResponse();
      if (route === "GET /repos/{owner}/{repo}/dependency-graph/sbom/generate-report") {
        return {
          status: 201,
          data: { sbom_url: "https://api.github.com/repos/example-org/example-repo/dependency-graph/sbom/fetch-report/report-uuid" },
          headers: {}
        };
      }
      if (route === "GET /repos/{owner}/{repo}/dependency-graph/sbom/fetch-report/{sbom_uuid}") {
        return { status: 202, data: {}, headers: { "retry-after": "1" } };
      }
      throw new Error(`Unexpected route: ${route}`);
    }
  };

  const collector = collectorWith(mock, { pollTimeout: 1 });
  const results = await collector.collect();
  if (!results[0]?.error?.includes("timeout")) {
    throw new Error(`Expected polling timeout error, got: ${results[0]?.error}`);
  }
  const failure = collector.getSummary().failures[0];
  if (failure?.category !== "timeout" || !failure.timedOut || failure.retryCount !== 1) {
    throw new Error(`Expected structured polling timeout metadata, got: ${JSON.stringify(failure)}`);
  }
}

async function testRedirectDownload() {
  const originalFetch = globalThis.fetch;
  let downloads = 0;
  globalThis.fetch = (async () => {
    downloads++;
    return new Response(JSON.stringify(sbomPayload.sbom), {
      status: 200,
      headers: { "content-type": "application/json", etag: "download-etag" }
    });
  }) as typeof fetch;

  const mock: MockOctokit = {
    async request(route) {
      if (route === "GET /orgs/{org}/repos") return repoListResponse();
      if (route === "GET /repos/{owner}/{repo}/dependency-graph/sbom/generate-report") {
        return {
          status: 201,
          data: { sbom_url: "https://api.github.com/repos/example-org/example-repo/dependency-graph/sbom/fetch-report/report-uuid" },
          headers: {}
        };
      }
      if (route === "GET /repos/{owner}/{repo}/dependency-graph/sbom/fetch-report/{sbom_uuid}") {
        return { status: 302, data: {}, headers: { location: "https://objects.example.test/report.json" } };
      }
      throw new Error(`Unexpected route: ${route}`);
    }
  };

  try {
    const results = await collectorWith(mock).collect();
    if (downloads !== 1) throw new Error(`Expected one redirected download, got ${downloads}`);
    if (results[0]?.error) throw new Error(`Expected redirected download to succeed: ${results[0].error}`);
    if (results[0]?.sbom?.spdxVersion !== "SPDX-2.3") throw new Error("Expected raw SPDX download to be normalized");
  } finally {
    globalThis.fetch = originalFetch;
  }
}

async function testQueuedGenerationStopsAfterOverallTimeout() {
  let generationRequests = 0;
  const mock: MockOctokit = {
    async request(route, parameters) {
      if (route === "GET /orgs/{org}/repos") {
        return {
          status: 200,
          data: [{ name: "first-repo" }, { name: "queued-repo" }],
          headers: {}
        };
      }
      if (route === "GET /repos/{owner}/{repo}/dependency-graph/sbom/generate-report") {
        generationRequests++;
        await new Promise(resolve => setTimeout(resolve, 150));
        return {
          status: 201,
          data: { sbom_url: `https://api.github.com/repos/example-org/${parameters.repo}/dependency-graph/sbom/fetch-report/report-uuid` },
          headers: {}
        };
      }
      throw new Error(`Unexpected route: ${route}`);
    }
  };

  const collector = collectorWith(mock, { overallTimeout: 100, concurrency: 1 });
  await collector.collect();
  if (generationRequests !== 1) {
    throw new Error(`Expected queued work to stop after the overall timeout, got ${generationRequests} generation requests`);
  }
  const summary = collector.getSummary();
  if (summary.failedCount !== 2 || summary.failures.some(failure => failure.category !== "timeout")) {
    throw new Error(`Expected both timed-out repositories to be reported: ${JSON.stringify(summary)}`);
  }
}

async function testGhesSynchronousFallback() {
  let synchronousRequests = 0;
  const mock: MockOctokit = {
    async request(route) {
      if (route === "GET /orgs/{org}/repos") return repoListResponse();
      if (route === "GET /repos/{owner}/{repo}/dependency-graph/sbom") {
        synchronousRequests++;
        return { status: 200, data: sbomPayload, headers: {} };
      }
      throw new Error(`Unexpected GHES route: ${route}`);
    }
  };

  const results = await collectorWith(mock, { ghes: true }).collect();
  if (synchronousRequests !== 1) throw new Error(`Expected one synchronous GHES request, got ${synchronousRequests}`);
  if (results[0]?.error) throw new Error(`Expected GHES fallback to succeed: ${results[0].error}`);
}

async function main() {
  await testImmediateCompletion();
  await testAsyncPolling();
  await testPollingTimeout();
  await testQueuedGenerationStopsAfterOverallTimeout();
  await testRedirectDownload();
  await testGhesSynchronousFallback();
  process.stdout.write("Async SBOM tests passed.\n");
}

main().catch(error => {
  console.error(error);
  process.exit(1);
});
