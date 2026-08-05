import { createOctokit } from "./octokit.js";

function response(status: number, data: unknown, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json", ...headers }
  });
}

function sequenceFetch(responses: Response[]) {
  let calls = 0;
  const requestFetch = (async () => {
    calls++;
    const next = responses.shift();
    if (!next) throw new Error("Unexpected request");
    return next;
  }) as typeof fetch;
  return { requestFetch, calls: () => calls };
}

async function testTransientServerRetry() {
  const transport = sequenceFetch([
    response(500, { message: "Temporary server error" }),
    response(200, { ok: true })
  ]);
  const octokit = createOctokit({
    token: "test-token",
    requestFetch: transport.requestFetch,
    retryAfterBaseValueMs: 0,
    suppressSecondaryRateLimitLogs: true
  });
  const result = await octokit.request("GET /test/transient");
  if (transport.calls() !== 2 || (result.data as { ok?: boolean }).ok !== true) {
    throw new Error("Transient 5xx response was not retried");
  }
}

async function testPrimaryRateLimitRetry() {
  const transport = sequenceFetch([
    response(403, { message: "API rate limit exceeded" }, {
      "x-ratelimit-remaining": "0",
      "x-ratelimit-reset": "0"
    }),
    response(200, { ok: true })
  ]);
  const octokit = createOctokit({
    token: "test-token",
    requestFetch: transport.requestFetch,
    retryAfterBaseValueMs: 0,
    suppressSecondaryRateLimitLogs: true
  });
  await octokit.request("GET /test/rate-limit");
  if (transport.calls() !== 2) throw new Error("Primary rate-limit response was not retried");
}

async function testSecondaryRateLimitRetryAfter() {
  let observedRetryAfter: number | undefined;
  const transport = sequenceFetch([
    response(403, { message: "You have exceeded a secondary rate limit." }, { "retry-after": "0.001" }),
    response(200, { ok: true })
  ]);
  const octokit = createOctokit({
    token: "test-token",
    requestFetch: transport.requestFetch,
    retryAfterBaseValueMs: 0,
    suppressSecondaryRateLimitLogs: true,
    onSecondaryRateLimitHit: retryAfter => { observedRetryAfter = retryAfter; }
  });
  await octokit.request("GET /test/secondary-rate-limit");
  if (transport.calls() !== 2 || observedRetryAfter !== 0.001) {
    throw new Error("Secondary rate-limit Retry-After was not honored");
  }
}

async function main() {
  await testTransientServerRetry();
  await testPrimaryRateLimitRetry();
  await testSecondaryRateLimitRetryAfter();
  process.stdout.write("Octokit resilience tests passed.\n");
}

main().catch(error => {
  console.error(error);
  process.exit(1);
});
