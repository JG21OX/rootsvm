// Node tests for RootSVM canonical HTTPS/www redirects and browser security headers.
// Run: node --test tests/security-headers.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";

import worker, { resetRateLimits, setRateLimitClock, rateLimitBucketCount } from "../worker/index.js";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const CONTENT_SECURITY_POLICY = [
  "default-src 'self'",
  "base-uri 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "form-action 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self'",
  "img-src 'self'",
  "font-src 'self'",
  "connect-src 'self'",
  "worker-src 'self'",
  "manifest-src 'self'",
].join("; ");
const HSTS_VALUE = "max-age=31536000; includeSubDomains";

const SPL_TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const MISSING = "11111111111111111111111111111112";
const TOKEN_OTHER = "SysvarC1ock11111111111111111111111111111111";

const env = {
  ASSETS: {
    fetch: async (req) => {
      const path = new URL(req.url).pathname;
      if (path === "/" || path === "/index.html") {
        return new Response("<!doctype html><title>RootSVM</title>", {
          status: 200,
          headers: { "Content-Type": "text/html; charset=utf-8" },
        });
      }
      if (path === "/styles.css") {
        return new Response("body{}", { status: 200, headers: { "Content-Type": "text/css" } });
      }
      if (path === "/assets/rootsvm_wasm.wasm") {
        return new Response(new Uint8Array([0, 97, 115, 109]), {
          status: 200,
          headers: { "Content-Type": "application/wasm" },
        });
      }
      if (path === "/data/scorecard.json") {
        return new Response("{}", { status: 200, headers: { "Content-Type": "application/json" } });
      }
      if (path === "/app.js") {
        return new Response("export {}", { status: 200, headers: { "Content-Type": "text/javascript" } });
      }
      return new Response("not found", { status: 404, headers: { "Content-Type": "text/plain" } });
    },
  },
};

function assertSecurityHeaders(response, { https }) {
  assert.equal(response.headers.get("Content-Security-Policy"), CONTENT_SECURITY_POLICY);
  assert.match(CONTENT_SECURITY_POLICY, /'wasm-unsafe-eval'/);
  assert.doesNotMatch(CONTENT_SECURITY_POLICY, /'unsafe-eval'/);
  assert.doesNotMatch(CONTENT_SECURITY_POLICY, /'unsafe-inline'/);
  assert.equal(response.headers.get("X-Frame-Options"), "DENY");
  assert.equal(response.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(response.headers.get("Referrer-Policy"), "strict-origin-when-cross-origin");
  assert.equal(
    response.headers.get("Permissions-Policy"),
    "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
  );
  if (https) {
    assert.equal(response.headers.get("Strict-Transport-Security"), HSTS_VALUE);
  } else {
    assert.equal(response.headers.get("Strict-Transport-Security"), null);
  }
}

function mockRpc(accounts) {
  const original = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const u = String(url);
    if (u.includes("verify.osec.io")) {
      return new Response(JSON.stringify({ is_verified: false }), { status: 200 });
    }
    const body = JSON.parse(init.body);
    if (body.method === "getAccountInfo") {
      const acct = accounts[body.params[0]] || null;
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          result: {
            context: { slot: 1 },
            value: acct
              ? {
                  owner: acct.owner,
                  executable: !!acct.executable,
                  lamports: 1,
                  data: [Buffer.from(acct.data).toString("base64"), "base64"],
                }
              : null,
          },
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    }
    return new Response("{}", { status: 500 });
  };
  return () => {
    globalThis.fetch = original;
  };
}

test("http://rootsvm.com/ redirects to https://rootsvm.com/", async () => {
  const r = await worker.fetch(new Request("http://rootsvm.com/"), env);
  assert.equal(r.status, 301);
  assert.equal(r.headers.get("Location"), "https://rootsvm.com/");
  assertSecurityHeaders(r, { https: false });
});

test("http://www.rootsvm.com/program/ABC?cluster=devnet preserves path and query", async () => {
  const r = await worker.fetch(new Request("http://www.rootsvm.com/program/ABC?cluster=devnet"), env);
  assert.equal(r.status, 301);
  assert.equal(r.headers.get("Location"), "https://rootsvm.com/program/ABC?cluster=devnet");
  assertSecurityHeaders(r, { https: false });
});

test("https://www.rootsvm.com/mint/XYZ?cluster=mainnet preserves path and query", async () => {
  const r = await worker.fetch(new Request("https://www.rootsvm.com/mint/XYZ?cluster=mainnet"), env);
  assert.equal(r.status, 301);
  assert.equal(r.headers.get("Location"), "https://rootsvm.com/mint/XYZ?cluster=mainnet");
  assertSecurityHeaders(r, { https: true });
});

test("canonical redirects also cover static assets, index.html, and /api/audit", async () => {
  const cases = [
    ["http://rootsvm.com/index.html", "https://rootsvm.com/index.html"],
    ["http://rootsvm.com/data/scorecard.json", "https://rootsvm.com/data/scorecard.json"],
    ["http://www.rootsvm.com/styles.css", "https://rootsvm.com/styles.css"],
    ["https://www.rootsvm.com/assets/rootsvm_wasm.wasm", "https://rootsvm.com/assets/rootsvm_wasm.wasm"],
    ["http://rootsvm.com/api/audit?program=ABC&cluster=devnet", "https://rootsvm.com/api/audit?program=ABC&cluster=devnet"],
    ["https://www.rootsvm.com/program/ABC?cluster=devnet", "https://rootsvm.com/program/ABC?cluster=devnet"],
  ];
  for (const [from, to] of cases) {
    const r = await worker.fetch(new Request(from), env);
    assert.equal(r.status, 301, from);
    assert.equal(r.headers.get("Location"), to, from);
  }
});

test("localhost and 127.0.0.1 are not redirected", async () => {
  const locals = [
    "http://localhost:8787/",
    "http://127.0.0.1:8787/data/scorecard.json",
    "http://localhost:8787/program/ABC?cluster=devnet",
    "http://localhost:8787/api/audit?program=ABC",
  ];
  for (const url of locals) {
    const r = await worker.fetch(new Request(url), env);
    assert.notEqual(r.status, 301, url);
    assert.equal(r.headers.get("Location"), null, url);
  }
});

test("https://rootsvm.com/ is not redirected", async () => {
  const r = await worker.fetch(new Request("https://rootsvm.com/"), env);
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("Location"), null);
});

test("security headers are present on HTML, static assets, SPA deep links, and API responses", async () => {
  const paths = [
    "https://rootsvm.com/",
    "https://rootsvm.com/index.html",
    "https://rootsvm.com/styles.css",
    "https://rootsvm.com/app.js",
    "https://rootsvm.com/assets/rootsvm_wasm.wasm",
    "https://rootsvm.com/data/scorecard.json",
    "https://rootsvm.com/program/EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
    "https://rootsvm.com/mint/EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v?cluster=devnet",
  ];
  for (const url of paths) {
    const r = await worker.fetch(new Request(url), env);
    assert.equal(r.status, 200, url);
    assertSecurityHeaders(r, { https: true });
  }

  const missingAsset = await worker.fetch(new Request("https://rootsvm.com/does-not-exist.js"), env);
  assert.equal(missingAsset.status, 404);
  assertSecurityHeaders(missingAsset, { https: true });

  const localHtml = await worker.fetch(new Request("http://localhost:8787/"), env);
  assert.equal(localHtml.status, 200);
  assertSecurityHeaders(localHtml, { https: false });
});

test("security headers are present on /api/audit 400, 404, 405, and 422 responses", async () => {
  const restore = mockRpc({
    [TOKEN_OTHER]: { owner: SPL_TOKEN_PROGRAM, data: new Uint8Array([1, 2, 3]) },
  });
  try {
    const badCluster = await worker.fetch(
      new Request("https://rootsvm.com/api/audit?program=" + MISSING + "&cluster=testnet"),
      env
    );
    assert.equal(badCluster.status, 400);
    assertSecurityHeaders(badCluster, { https: true });

    const missingParam = await worker.fetch(new Request("https://rootsvm.com/api/audit"), env);
    assert.equal(missingParam.status, 400);
    assertSecurityHeaders(missingParam, { https: true });

    const invalid = await worker.fetch(new Request("https://rootsvm.com/api/audit?program=not-a-key"), env);
    assert.equal(invalid.status, 400);
    assertSecurityHeaders(invalid, { https: true });

    const notFound = await worker.fetch(new Request("https://rootsvm.com/api/audit?program=" + MISSING), env);
    assert.equal(notFound.status, 404);
    assertSecurityHeaders(notFound, { https: true });

    const unprocessable = await worker.fetch(
      new Request("https://rootsvm.com/api/audit?program=" + TOKEN_OTHER),
      env
    );
    assert.equal(unprocessable.status, 422);
    assertSecurityHeaders(unprocessable, { https: true });

    const method = await worker.fetch(new Request("https://rootsvm.com/api/audit", { method: "POST" }), env);
    assert.equal(method.status, 405);
    assertSecurityHeaders(method, { https: true });

    const options = await worker.fetch(
      new Request("https://rootsvm.com/api/audit", {
        method: "OPTIONS",
        headers: { Origin: "https://copycat.example", "Access-Control-Request-Method": "GET" },
      }),
      env
    );
    assert.equal(options.status, 405);
    assertSecurityHeaders(options, { https: true });
    assert.equal(options.headers.get("Access-Control-Allow-Origin"), null);
  } finally {
    restore();
  }
});

test("*.workers.dev hosts redirect 301 to https://rootsvm.com with path and query preserved", async () => {
  const cases = [
    ["https://rootsvm.blue-scene-e2a4.workers.dev/", "https://rootsvm.com/"],
    ["http://rootsvm.blue-scene-e2a4.workers.dev/program/ABC?cluster=devnet", "https://rootsvm.com/program/ABC?cluster=devnet"],
    [
      "https://rootsvm.blue-scene-e2a4.workers.dev/api/audit?program=ABC&cluster=devnet",
      "https://rootsvm.com/api/audit?program=ABC&cluster=devnet",
    ],
    ["https://1a2b3c4d-rootsvm.blue-scene-e2a4.workers.dev/mint/XYZ", "https://rootsvm.com/mint/XYZ"],
    ["https://rootsvm.blue-scene-e2a4.workers.dev/styles.css", "https://rootsvm.com/styles.css"],
  ];
  for (const [from, to] of cases) {
    const r = await worker.fetch(new Request(from), env);
    assert.equal(r.status, 301, from);
    assert.equal(r.headers.get("Location"), to, from);
  }
  const local = await worker.fetch(new Request("http://localhost:8787/"), env);
  assert.equal(local.status, 200);
  const loopback = await worker.fetch(new Request("http://127.0.0.1:8787/"), env);
  assert.equal(loopback.status, 200);
});

test("wrangler.jsonc disables the workers.dev route and preview URLs", () => {
  const config = JSON.parse(readFileSync(new URL("../wrangler.jsonc", import.meta.url), "utf8"));
  assert.equal(config.workers_dev, false);
  assert.equal(config.preview_urls, false);
  assert.equal(config.ratelimits, undefined);
});

test("/api/audit responses never include Access-Control-Allow-Origin, even with a foreign Origin", async () => {
  resetRateLimits();
  const restore = mockRpc({
    [SPL_TOKEN_PROGRAM]: { owner: "BPFLoaderUpgradeab1e11111111111111111111111", executable: true, data: new Uint8Array(36) },
  });
  try {
    const foreign = { Origin: "https://copycat.example" };
    const responses = [
      await worker.fetch(new Request("https://rootsvm.com/api/audit?program=" + SPL_TOKEN_PROGRAM, { headers: foreign }), env),
      await worker.fetch(new Request("https://rootsvm.com/api/audit", { headers: foreign }), env),
      await worker.fetch(new Request("https://rootsvm.com/api/audit?program=not-a-key", { headers: foreign }), env),
      await worker.fetch(new Request("https://rootsvm.com/api/audit", { method: "POST", headers: foreign }), env),
      await worker.fetch(new Request("https://rootsvm.com/api/audit", { method: "OPTIONS", headers: foreign }), env),
    ];
    for (const r of responses) {
      assert.equal(r.headers.get("Access-Control-Allow-Origin"), null);
      assert.equal(r.headers.get("Access-Control-Allow-Methods"), null);
      assert.equal(r.headers.get("Access-Control-Allow-Headers"), null);
    }
    assert.equal(responses[3].status, 405);
    assert.equal(responses[4].status, 405);
  } finally {
    restore();
    resetRateLimits();
  }
});

test("per-IP rate limiting returns 429 with Retry-After after 30 requests and resets after the window", async () => {
  resetRateLimits();
  let now = 1_000_000;
  setRateLimitClock(() => now);
  try {
    const ipA = { "CF-Connecting-IP": "203.0.113.10" };
    const ipB = { "CF-Connecting-IP": "203.0.113.20" };
    for (let i = 1; i <= 30; i++) {
      const r = await worker.fetch(new Request("https://rootsvm.com/api/audit", { headers: ipA }), env);
      assert.equal(r.status, 400, "request " + i);
      assert.equal(r.headers.get("X-RateLimit-Limit"), "30");
      assert.equal(r.headers.get("X-RateLimit-Remaining"), String(30 - i));
    }
    now += 15_000;
    const limited = await worker.fetch(new Request("https://rootsvm.com/api/audit", { headers: ipA }), env);
    assert.equal(limited.status, 429);
    assert.deepEqual(await limited.json(), { error: "Rate limit exceeded. Try again shortly." });
    assert.equal(limited.headers.get("Retry-After"), "45");
    assert.equal(limited.headers.get("Cache-Control"), "no-store");
    assert.equal(limited.headers.get("X-RateLimit-Limit"), "30");
    assert.equal(limited.headers.get("X-RateLimit-Remaining"), "0");
    assert.equal(limited.headers.get("Access-Control-Allow-Origin"), null);
    assertSecurityHeaders(limited, { https: true });

    const otherIp = await worker.fetch(new Request("https://rootsvm.com/api/audit", { headers: ipB }), env);
    assert.equal(otherIp.status, 400);
    assert.equal(otherIp.headers.get("X-RateLimit-Remaining"), "29");

    const page = await worker.fetch(new Request("https://rootsvm.com/", { headers: ipA }), env);
    assert.equal(page.status, 200);
    assert.equal(page.headers.get("X-RateLimit-Limit"), null);

    now += 45_000;
    const afterWindow = await worker.fetch(new Request("https://rootsvm.com/api/audit", { headers: ipA }), env);
    assert.equal(afterWindow.status, 400);
    assert.equal(afterWindow.headers.get("X-RateLimit-Remaining"), "29");
  } finally {
    setRateLimitClock(null);
    resetRateLimits();
  }
});

test("rate limiting falls back to X-Forwarded-For, honors env.RATE_LIMIT_MAX, and prunes expired buckets", async () => {
  resetRateLimits();
  let now = 5_000_000;
  setRateLimitClock(() => now);
  try {
    const small = { ...env, RATE_LIMIT_MAX: "2" };
    const fwd = { "X-Forwarded-For": "198.51.100.7, 10.0.0.1" };
    assert.equal((await worker.fetch(new Request("https://rootsvm.com/api/audit", { headers: fwd }), small)).status, 400);
    const second = await worker.fetch(new Request("https://rootsvm.com/api/audit", { headers: fwd }), small);
    assert.equal(second.status, 400);
    assert.equal(second.headers.get("X-RateLimit-Limit"), "2");
    assert.equal(second.headers.get("X-RateLimit-Remaining"), "0");
    const third = await worker.fetch(
      new Request("https://rootsvm.com/api/audit", { headers: { "X-Forwarded-For": "198.51.100.7" } }),
      small
    );
    assert.equal(third.status, 429);

    const unknownA = await worker.fetch(new Request("https://rootsvm.com/api/audit"), small);
    assert.equal(unknownA.status, 400);
    assert.equal(rateLimitBucketCount(), 2);

    now += 60_000;
    await worker.fetch(new Request("https://rootsvm.com/api/audit", { headers: { "CF-Connecting-IP": "192.0.2.1" } }), small);
    assert.equal(rateLimitBucketCount(), 1);

    resetRateLimits();
    assert.equal(rateLimitBucketCount(), 0);
  } finally {
    setRateLimitClock(null);
    resetRateLimits();
  }
});

function mockEdgeCache() {
  const store = new Map();
  const puts = [];
  return {
    store,
    puts,
    async match(key) {
      const hit = store.get(key.url);
      return hit ? hit.clone() : undefined;
    },
    async put(key, response) {
      puts.push(key.url);
      store.set(key.url, response.clone());
    },
  };
}

const fixtureDir = path.dirname(fileURLToPath(import.meta.url));
const USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";

test("Workers Cache API serves repeated successful /api/audit responses without calling RPC and never caches errors", async () => {
  resetRateLimits();
  const cache = mockEdgeCache();
  const cacheEnv = { ...env, AUDIT_CACHE: cache };
  let rpcCalls = 0;
  const restoreInner = mockRpc({
    [USDC]: { owner: SPL_TOKEN_PROGRAM, data: new Uint8Array(readFileSync(path.join(fixtureDir, "fixtures", "usdc-mint.bin"))) },
    [TOKEN_OTHER]: { owner: SPL_TOKEN_PROGRAM, data: new Uint8Array([1, 2, 3]) },
  });
  const mocked = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    rpcCalls += 1;
    return mocked(url, init);
  };
  const waited = [];
  const ctx = { waitUntil: (p) => waited.push(p) };
  try {
    // Errors are never stored.
    for (const bad of [
      "https://rootsvm.com/api/audit?program=" + MISSING,
      "https://rootsvm.com/api/audit?program=" + USDC + "&cluster=testnet",
      "https://rootsvm.com/api/audit",
      "https://rootsvm.com/api/audit?program=" + TOKEN_OTHER,
    ]) {
      const r = await worker.fetch(new Request(bad), cacheEnv, ctx);
      assert.ok(r.status >= 400, bad + " -> " + r.status);
      assert.equal(r.headers.get("Cache-Control"), "no-store", bad);
    }
    await Promise.all(waited);
    assert.equal(cache.puts.length, 0);

    // First successful request is a miss and is stored under the canonical key via ctx.waitUntil.
    const first = await worker.fetch(new Request("https://rootsvm.com/api/audit?program=" + USDC), cacheEnv, ctx);
    assert.equal(first.status, 200);
    assert.equal(first.headers.get("Cache-Control"), "public, max-age=60");
    assert.equal(first.headers.get("X-RootSVM-Cache"), "MISS");
    const firstBody = await first.json();
    assert.equal(firstBody.kind, "mint");
    assert.equal(waited.length, 1);
    await Promise.all(waited);
    assert.deepEqual(cache.puts, ["https://rootsvm.com/api/audit?address=" + USDC + "&cluster=mainnet"]);
    const callsAfterMiss = rpcCalls;
    assert.ok(callsAfterMiss > 0);

    // Repeat, alias (mint=), explicit cluster=mainnet, and a different host all hit the same cache entry.
    for (const again of [
      "https://rootsvm.com/api/audit?program=" + USDC,
      "https://rootsvm.com/api/audit?mint=" + USDC,
      "https://rootsvm.com/api/audit?address=" + USDC + "&cluster=mainnet",
      "http://localhost:8787/api/audit?program=" + USDC,
    ]) {
      const hit = await worker.fetch(new Request(again), cacheEnv, ctx);
      assert.equal(hit.status, 200, again);
      assert.equal(hit.headers.get("X-RootSVM-Cache"), "HIT", again);
      assert.equal(hit.headers.get("Cache-Control"), "public, max-age=60", again);
      assert.equal(hit.headers.get("Access-Control-Allow-Origin"), null, again);
      assert.equal(hit.headers.get("X-RateLimit-Limit"), "30", again);
      assertSecurityHeaders(hit, { https: again.startsWith("https:") });
      assert.deepEqual(await hit.json(), firstBody, again);
    }
    assert.equal(rpcCalls, callsAfterMiss, "cache hits must not call RPC");

    // Devnet is cached separately from mainnet.
    const devnet = await worker.fetch(
      new Request("https://rootsvm.com/api/audit?program=" + USDC + "&cluster=devnet"),
      cacheEnv,
      ctx
    );
    assert.equal(devnet.headers.get("X-RootSVM-Cache"), "MISS");
    await Promise.all(waited);
    assert.ok(cache.puts.includes("https://rootsvm.com/api/audit?address=" + USDC + "&cluster=devnet"));

    // Rate-limited requests are never served from or stored in the cache.
    const limitedEnv = { ...cacheEnv, RATE_LIMIT_MAX: "1" };
    resetRateLimits();
    const ip = { "CF-Connecting-IP": "203.0.113.99" };
    const ok = await worker.fetch(new Request("https://rootsvm.com/api/audit?program=" + USDC, { headers: ip }), limitedEnv, ctx);
    assert.equal(ok.status, 200);
    const putsBefore = cache.puts.length;
    const limited = await worker.fetch(
      new Request("https://rootsvm.com/api/audit?program=" + USDC, { headers: ip }),
      limitedEnv,
      ctx
    );
    assert.equal(limited.status, 429);
    assert.equal(limited.headers.get("Cache-Control"), "no-store");
    await Promise.all(waited);
    assert.equal(cache.puts.length, putsBefore);
  } finally {
    globalThis.fetch = mocked;
    restoreInner();
    resetRateLimits();
  }
});

test("without any Cache API available, /api/audit still works and is not marked as cached", async () => {
  resetRateLimits();
  assert.equal(typeof caches, "undefined");
  const restore = mockRpc({
    [USDC]: { owner: SPL_TOKEN_PROGRAM, data: new Uint8Array(readFileSync(path.join(fixtureDir, "fixtures", "usdc-mint.bin"))) },
  });
  try {
    const r = await worker.fetch(new Request("https://rootsvm.com/api/audit?program=" + USDC), env);
    assert.equal(r.status, 200);
    assert.equal(r.headers.get("X-RootSVM-Cache"), null);
  } finally {
    restore();
    resetRateLimits();
  }
});
