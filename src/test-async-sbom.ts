import { SbomCollector } from "./sbomCollector.js";
import fs from "fs";
import os from "os";
import path from "path";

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

function collectorWith(mock: MockOctokit, options: { ghes?: boolean; pollTimeout?: number; overallTimeout?: number; concurrency?: number; caBundlePath?: string } = {}) {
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
    concurrency: options.concurrency ?? 5,
    caBundlePath: options.caBundlePath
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

async function testTextPlainCompletion() {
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
        return {
          status: 200,
          data: JSON.stringify(sbomPayload.sbom),
          headers: { "content-type": "text/plain; charset=utf-8" }
        };
      }
      throw new Error(`Unexpected route: ${route}`);
    }
  };

  const results = await collectorWith(mock).collect();
  if (results[0]?.error || results[0]?.sbom?.spdxVersion !== "SPDX-2.3") {
    throw new Error(`Expected text/plain SPDX JSON to succeed: ${results[0]?.error}`);
  }
}

async function testMalformedTextCompletion() {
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
        return { status: 200, data: "not-json", headers: { "content-type": "text/plain" } };
      }
      throw new Error(`Unexpected route: ${route}`);
    }
  };

  const results = await collectorWith(mock).collect();
  if (!results[0]?.error?.includes("invalid_response")) {
    throw new Error(`Expected malformed text response to fail validation: ${results[0]?.error}`);
  }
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
        return { status: 202, data: {}, headers: { "retry-after": "11" } };
      }
      throw new Error(`Unexpected route: ${route}`);
    }
  };

  const collector = collectorWith(mock, { pollTimeout: 10_000, overallTimeout: 20_000 });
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
  let downloads = 0;
  const downloadFetch = async () => {
    downloads++;
    return new Response(JSON.stringify(sbomPayload.sbom), {
      status: 200,
      headers: { "content-type": "application/json", etag: "download-etag" }
    });
  };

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

  const collector = collectorWith(mock);
  (collector as unknown as { downloadFetch: typeof downloadFetch }).downloadFetch = downloadFetch;
  const results = await collector.collect();
  if (downloads !== 1) throw new Error(`Expected one redirected download, got ${downloads}`);
  if (results[0]?.error) throw new Error(`Expected redirected download to succeed: ${results[0].error}`);
  if (results[0]?.sbom?.spdxVersion !== "SPDX-2.3") throw new Error("Expected raw SPDX download to be normalized");
}

async function testDownloadRejectsInsecureRedirect() {
  const mock: MockOctokit = {
    async request(route) {
      if (route === "GET /orgs/{org}/repos") return repoListResponse();
      if (route === "GET /repos/{owner}/{repo}/dependency-graph/sbom/generate-report") {
        return { status: 201, data: { sbom_url: "https://api.github.com/repos/example-org/example-repo/dependency-graph/sbom/fetch-report/report-uuid" }, headers: {} };
      }
      if (route === "GET /repos/{owner}/{repo}/dependency-graph/sbom/fetch-report/{sbom_uuid}") {
        return { status: 302, data: {}, headers: { location: "https://objects.example.test/report.json" } };
      }
      throw new Error(`Unexpected route: ${route}`);
    }
  };
  const collector = collectorWith(mock);
  (collector as unknown as { downloadFetch: typeof fetch }).downloadFetch = async () => new Response(null, {
    status: 302,
    headers: { location: "http://127.0.0.1/report.json" }
  });
  const results = await collector.collect();
  if (!results[0]?.error?.includes("invalid_response")) throw new Error(`Expected insecure redirect rejection, got: ${results[0]?.error}`);
}

async function testDownloadUsesConfiguredCa() {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "sbom-ca-test-"));
  const caPath = path.join(tempDir, "ca.pem");
  fs.writeFileSync(caPath, "test-ca");
  let receivedAgent = false;
  const mock: MockOctokit = {
    async request(route) {
      if (route === "GET /orgs/{org}/repos") return repoListResponse();
      if (route === "GET /repos/{owner}/{repo}/dependency-graph/sbom/generate-report") {
        return { status: 201, data: { sbom_url: "https://api.github.com/repos/example-org/example-repo/dependency-graph/sbom/fetch-report/report-uuid" }, headers: {} };
      }
      if (route === "GET /repos/{owner}/{repo}/dependency-graph/sbom/fetch-report/{sbom_uuid}") {
        return { status: 302, data: {}, headers: { location: "https://objects.example.test/report.json" } };
      }
      throw new Error(`Unexpected route: ${route}`);
    }
  };
  try {
    const collector = collectorWith(mock, { caBundlePath: caPath });
    (collector as unknown as { downloadFetch: (url: URL, init?: { agent?: unknown }) => Promise<Response> }).downloadFetch = async (_url, init) => {
      receivedAgent = init?.agent !== undefined;
      return new Response(JSON.stringify(sbomPayload.sbom), { status: 200 });
    };
    const results = await collector.collect();
    if (results[0]?.error || !receivedAgent) throw new Error("Configured CA agent was not used for the SBOM download");
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

async function testGenerationRequestIsAbortedAtDeadline() {
  const mock: MockOctokit = {
    async request(route, parameters) {
      if (route === "GET /orgs/{org}/repos") return repoListResponse();
      if (route === "GET /repos/{owner}/{repo}/dependency-graph/sbom/generate-report") {
        const signal = (parameters.request as { signal?: AbortSignal } | undefined)?.signal;
        return await new Promise<MockResponse>((_resolve, reject) => {
          const fallback = setTimeout(() => reject(new Error("Request signal did not abort")), 500);
          signal?.addEventListener("abort", () => {
            clearTimeout(fallback);
            reject(signal.reason);
          }, { once: true });
        });
      }
      throw new Error(`Unexpected route: ${route}`);
    }
  };
  const collector = collectorWith(mock, { overallTimeout: 20, pollTimeout: 1000 });
  const started = Date.now();
  const results = await collector.collect();
  if (Date.now() - started > 250 || !results[0]?.error?.includes("timeout")) {
    throw new Error(`Generation request did not abort at the collection deadline: ${results[0]?.error}`);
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
  await testTextPlainCompletion();
  await testMalformedTextCompletion();
  await testAsyncPolling();
  await testPollingTimeout();
  await testQueuedGenerationStopsAfterOverallTimeout();
  await testGenerationRequestIsAbortedAtDeadline();
  await testRedirectDownload();
  await testDownloadRejectsInsecureRedirect();
  await testDownloadUsesConfiguredCa();
  await testGhesSynchronousFallback();
  process.stdout.write("Async SBOM tests passed.\n");
}

main().catch(error => {
  console.error(error);
  process.exit(1);
});
