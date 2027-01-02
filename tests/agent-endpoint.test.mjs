import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import worker, { resetRateLimits } from "../worker/index.js";
import { resetLeanCache } from "../worker/proof-chain.js";
import { SPL_TOKEN_PROGRAM, TOKEN_2022_PROGRAM } from "../worker/mint.js";
import { base58Decode, base58Encode } from "../site/sbpf.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const TOKEN = SPL_TOKEN_PROGRAM;
const USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const PYUSD = "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo";
const PROGRAM = base58Encode(new Uint8Array(32).fill(7));
const PROGRAM_DATA = base58Encode(new Uint8Array(32).fill(8));
const AUTHORITY = base58Encode(new Uint8Array(32).fill(9));
const MISSING = base58Encode(new Uint8Array(32).fill(10));
const OTHER = base58Encode(new Uint8Array(32).fill(11));
const NOTE = "Facts from on-chain data and public sources, not a safety rating.";

const fixture = (name) => fs.readFileSync(path.join(ROOT, name));

function upgradeableAccounts(option) {
  const program = Buffer.alloc(36);
  program.writeUInt32LE(2, 0);
  Buffer.from(base58Decode(PROGRAM_DATA)).copy(program, 4);
  const data = Buffer.alloc(45);
  data.writeUInt32LE(3, 0);
  data[12] = option;
  Buffer.from(base58Decode(AUTHORITY)).copy(data, 13);
  return {
    [PROGRAM]: { owner: "BPFLoaderUpgradeab1e11111111111111111111111", executable: true, data: program },
    [PROGRAM_DATA]: {
      owner: "BPFLoaderUpgradeab1e11111111111111111111111",
      data: Buffer.concat([data, fixture("site/assets/vault_v1.so")]),
    },
  };
}

function setup(t, { option = 1, build = "none", rpcFail = false, envOverrides = {} } = {}) {
  const accounts = {
    ...upgradeableAccounts(option),
    [TOKEN]: {
      owner: "BPFLoader2111111111111111111111111111111111",
      executable: true,
      data: fixture("site/assets/vault_v1.so"),
    },
    [USDC]: { owner: SPL_TOKEN_PROGRAM, data: fixture("tests/fixtures/usdc-mint.bin") },
    [PYUSD]: { owner: TOKEN_2022_PROGRAM, data: fixture("tests/fixtures/pyusd-mint.bin") },
    [OTHER]: { owner: "11111111111111111111111111111111", data: Buffer.alloc(0) },
  };
  const calls = [];
  const store = new Map();
  const cache = {
    store,
    async match(key) {
      const hit = store.get(key.url);
      return hit ? hit.clone() : undefined;
    },
    async put(key, response) {
      store.set(key.url, response.clone());
    },
  };
  const env = {
    AUDIT_CACHE: cache,
    SOLANA_RPC_URL: "https://rpc.example.test/mainnet",
    SOLANA_DEVNET_RPC_URL: "https://rpc.example.test/devnet",
    ASSETS: {
      fetch: async (req) => {
        const name = new URL(req.url).pathname.slice(1);
        const file = path.join(ROOT, "site", name);
        if (!name || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
          return new Response("not found", { status: 404 });
        }
        return new Response(req.method === "HEAD" ? null : fs.readFileSync(file), {
          headers: { "Content-Type": name.endsWith(".xml") ? "application/xml" : "application/octet-stream" },
        });
      },
    },
    ...envOverrides,
  };
  const original = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const u = String(url);
    calls.push(u);
    if (u.includes("verify.osec.io")) {
      if (build === "unavailable") return new Response("error", { status: 500 });
      if (build === "none") return Response.json({ is_verified: false });
      const { dualHash } = await import("../site/sbpf.js");
      const hash =
        build === "match" ? (await dualHash(new Uint8Array(fixture("site/assets/vault_v1.so")))).padded_sha256 : "b".repeat(64);
      return Response.json({ is_verified: true, executable_hash: hash });
    }
    if (u.startsWith("https://leanclient.app")) {
      if (u.endsWith("/api/bounties")) return Response.json({ bounties: [] });
      return new Response(null, { status: 404 });
    }
    if (u.startsWith("https://rpc.example.test")) {
      if (rpcFail) return new Response("error", { status: 503 });
      const body = JSON.parse(init.body);
      const acct = accounts[body.params[0]];
      return Response.json({
        jsonrpc: "2.0",
        id: 1,
        result: {
          context: { slot: 123 },
          value: acct
            ? {
                owner: acct.owner,
                executable: Boolean(acct.executable),
                lamports: 1,
                data: [Buffer.from(acct.data).toString("base64"), "base64"],
              }
            : null,
        },
      });
    }
    throw new Error("Unexpected fetch: " + u);
  };
  t.after(() => {
    globalThis.fetch = original;
  });

  const get = (pathname, init) => worker.fetch(new Request("https://rootsvm.com" + pathname, init), env);
  const verdict = (address, cluster) =>
    get(
      "/api/v1/verdict?address=" +
        encodeURIComponent(address) +
        (cluster === undefined ? "" : "&cluster=" + encodeURIComponent(cluster))
    );
  const post = (body, headers = {}) =>
    get("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", ...headers },
      body: typeof body === "string" ? body : JSON.stringify(body),
    });
  const rpc = (method, params, headers) =>
    post({ jsonrpc: "2.0", id: 1, method, ...(params === undefined ? {} : { params }) }, headers);
  const call = async (name, args) => {
    const response = await rpc("tools/call", { name, arguments: args });
    return response.json();
  };
  return { env, calls, cache, get, verdict, post, rpc, call };
}

beforeEach(() => {
  resetRateLimits();
  resetLeanCache();
});

test("verdict describes an upgradeable program with a stable field order", async (t) => {
  const s = setup(t);
  const r = await s.verdict(PROGRAM);
  assert.equal(r.status, 200);
  const body = await r.json();
  assert.deepEqual(Object.keys(body), [
    "schema_version",
    "address",
    "cluster",
    "kind",
    "checked_slot",
    "checked_at",
    "report_url",
    "note",
    "upgradeable",
    "upgrade_authority",
    "verified_build",
    "proof_chain_summary",
    "links",
    "capabilities",
  ]);
  assert.equal(body.schema_version, "1");
  assert.equal(body.address, PROGRAM);
  assert.equal(body.cluster, "mainnet");
  assert.equal(body.kind, "program");
  assert.equal(body.checked_slot, 123);
  assert.equal(new Date(body.checked_at).toISOString(), body.checked_at);
  assert.equal(body.report_url, "https://rootsvm.com/program/" + PROGRAM);
  assert.equal(body.note, NOTE);
  assert.equal(body.upgradeable, true);
  assert.equal(body.upgrade_authority, AUTHORITY);
  assert.equal(body.verified_build, "unverified");
  assert.equal(body.proof_chain_summary.total, 5);
  assert.deepEqual(body.links, [
    { id: "model_proof", status: "not_checked" },
    { id: "source_matches_model", status: "not_checked" },
    { id: "compiler", status: "not_checked" },
    { id: "bytecode_matches_source", status: "not_checked" },
    { id: "frozen", status: "broken" },
  ]);
  assert.deepEqual(Object.keys(body.capabilities), [
    "cpi_capable",
    "uses_panic",
    "uses_crypto_syscalls",
    "has_unknown_syscalls",
  ]);
  assert.ok(Object.values(body.capabilities).every((v) => typeof v === "boolean"));
  assert.equal(JSON.stringify(await (await s.verdict(PROGRAM)).json()), JSON.stringify(body));
});

test("verdict describes immutable programs and devnet reports", async (t) => {
  const s = setup(t, { option: 0 });
  for (const address of [PROGRAM, TOKEN]) {
    const body = await (await s.verdict(address)).json();
    assert.equal(body.kind, "program");
    assert.equal(body.upgradeable, false);
    assert.equal(body.upgrade_authority, null);
    assert.deepEqual(body.links.at(-1), { id: "frozen", status: "checked" });
  }
  const dev = await (await s.verdict(PROGRAM, "devnet")).json();
  assert.equal(dev.cluster, "devnet");
  assert.equal(dev.report_url, "https://rootsvm.com/program/" + PROGRAM + "?cluster=devnet");
  assert.ok(s.calls.includes("https://rpc.example.test/devnet"));
});

for (const [build, expected] of [
  ["match", "matched"],
  ["mismatch", "mismatch"],
  ["none", "unverified"],
  ["unavailable", "unverified"],
]) {
  test("verdict maps verified build " + build + " to " + expected, async (t) => {
    const s = setup(t, { build });
    const body = await (await s.verdict(PROGRAM)).json();
    assert.equal(body.verified_build, expected);
  });
}

test("verdict describes SPL Token and Token-2022 mints", async (t) => {
  const s = setup(t);
  const usdc = await (await s.verdict(USDC)).json();
  assert.equal(usdc.kind, "mint");
  assert.equal(usdc.report_url, "https://rootsvm.com/mint/" + USDC);
  assert.equal(usdc.token_program, "spl-token");
  assert.equal(usdc.mint_authority, "BJE5MMbqXjVwjAF7oxwPYXnTXDyspzZyt4vwenNw5ruG");
  assert.equal(usdc.freeze_authority, "7dGbd2QZcCKcTndnHcTL8q7SMVXAkp688NTQYwrRCrar");
  assert.match(usdc.supply, /^\d+$/);
  assert.equal(usdc.decimals, 6);
  assert.deepEqual(usdc.extensions, []);
  assert.deepEqual(usdc.flagged_extensions, []);

  const pyusd = await (await s.verdict(PYUSD)).json();
  assert.equal(pyusd.kind, "mint");
  assert.equal(pyusd.token_program, "token-2022");
  assert.deepEqual(pyusd.extensions, [
    "MintCloseAuthority",
    "PermanentDelegate",
    "TransferFeeConfig",
    "ConfidentialTransferMint",
    "ConfidentialTransferFeeConfig",
    "TransferHook",
    "MetadataPointer",
    "TokenMetadata",
  ]);
  assert.deepEqual(pyusd.flagged_extensions, [
    "PermanentDelegate",
    "ConfidentialTransferMint",
    "ConfidentialTransferFeeConfig",
  ]);
});

test("verdict returns errors for invalid, missing, unsupported, and unavailable accounts", async (t) => {
  const s = setup(t);
  for (const r of [
    await s.verdict("not-an-address"),
    await s.verdict("1".repeat(44)),
    await s.get("/api/v1/verdict"),
  ]) {
    assert.equal(r.status, 400);
    const body = await r.json();
    assert.equal(body.schema_version, "1");
    assert.equal(body.kind, "invalid");
    assert.match(body.error, /Invalid Solana address/);
    assert.equal(body.report_url, null);
  }
  assert.equal((await s.verdict(TOKEN, "testnet")).status, 400);
  assert.equal((await s.get("/api/v1/verdict?address=" + TOKEN + "&address=" + USDC)).status, 400);
  assert.equal(s.calls.length, 0);

  const missing = await s.verdict(MISSING);
  assert.equal(missing.status, 404);
  const body = await missing.json();
  assert.equal(body.kind, "not_found");
  assert.equal(body.address, MISSING);
  assert.equal(body.checked_slot, null);
  assert.equal(body.note, NOTE);
  assert.match(body.error, /not found/i);

  const other = await s.verdict(OTHER);
  assert.equal(other.status, 422);
  assert.match((await other.json()).error, /not an executable/);
  assert.equal((await s.get("/api/v1/unknown")).status, 404);
  assert.equal(s.cache.store.size, 0);
});

test("verdict and MCP report RPC failures", async (t) => {
  const s = setup(t, { rpcFail: true });
  const r = await s.verdict(TOKEN);
  assert.equal(r.status, 502);
  assert.match((await r.json()).error, /Live audit failed/);
  const result = await s.call("audit_program", { address: TOKEN });
  assert.equal(result.result.isError, true);
});

test("CORS and preflight apply only to /api/v1 and /mcp", async (t) => {
  const s = setup(t);
  const origin = { Origin: "https://example.com" };

  for (const [pathname, methods] of [
    ["/api/v1/verdict", "GET, OPTIONS"],
    ["/mcp", "POST, OPTIONS"],
  ]) {
    const preflight = await s.get(pathname, {
      method: "OPTIONS",
      headers: { ...origin, "Access-Control-Request-Method": methods.split(",")[0] },
    });
    assert.equal(preflight.status, 204);
    assert.equal(preflight.headers.get("Access-Control-Allow-Origin"), "*");
    assert.equal(preflight.headers.get("Access-Control-Allow-Methods"), methods);
    assert.equal(await preflight.text(), "");
  }
  const mcpPreflight = await s.get("/mcp", { method: "OPTIONS" });
  assert.match(mcpPreflight.headers.get("Access-Control-Allow-Headers"), /Content-Type/);
  assert.match(mcpPreflight.headers.get("Access-Control-Allow-Headers"), /MCP-Protocol-Version/);

  for (const r of [
    await s.verdict(TOKEN),
    await s.verdict("bad"),
    await s.rpc("ping"),
    await s.get("/mcp"),
    await s.post({ jsonrpc: "2.0", method: "notifications/initialized" }),
  ]) {
    assert.equal(r.headers.get("Access-Control-Allow-Origin"), "*");
    assert.equal(r.headers.get("X-Content-Type-Options"), "nosniff");
  }

  const post = await s.get("/api/v1/verdict", { method: "POST" });
  assert.equal(post.status, 405);
  assert.equal(post.headers.get("Allow"), "GET, OPTIONS");

  const audit = await s.get("/api/audit?address=" + TOKEN, { headers: origin });
  assert.equal(audit.status, 200);
  assert.equal(audit.headers.get("Access-Control-Allow-Origin"), null);
  assert.equal((await audit.json()).program_id, TOKEN);
  for (const pathname of ["/api/audit?address=" + TOKEN, "/llms.txt"]) {
    const r = await s.get(pathname);
    assert.equal(r.headers.get("Access-Control-Allow-Origin"), null);
  }
  const auditOptions = await s.get("/api/audit", { method: "OPTIONS", headers: origin });
  assert.equal(auditOptions.status, 405);
  assert.equal(auditOptions.headers.get("Access-Control-Allow-Origin"), null);
});

test("verdict, MCP, and /api/audit share the audit cache", async (t) => {
  const s = setup(t);
  const first = await s.verdict(TOKEN);
  assert.equal(first.headers.get("X-RootSVM-Cache"), "MISS");
  const body = await first.json();
  const count = s.calls.length;
  assert.ok(count > 0);

  const second = await s.verdict(TOKEN, "mainnet");
  assert.equal(second.headers.get("X-RootSVM-Cache"), "HIT");
  assert.deepEqual(await second.json(), body);
  const tool = await s.call("audit_program", { address: TOKEN });
  assert.deepEqual(tool.result.structuredContent, body);
  const audit = await s.get("/api/audit?address=" + TOKEN);
  assert.equal(audit.headers.get("X-RootSVM-Cache"), "HIT");
  assert.deepEqual((await s.call("proof_chain", { address: TOKEN })).result.structuredContent, (await audit.json()).proof_chain);
  assert.equal(s.calls.length, count);
  assert.deepEqual(
    Array.from(s.cache.store.keys()),
    ["https://rootsvm.com/api/audit?address=" + TOKEN + "&cluster=mainnet"]
  );

  const mint = await s.call("audit_mint", { address: USDC });
  assert.equal(mint.result.isError, false);
  assert.equal((await s.verdict(USDC)).headers.get("X-RootSVM-Cache"), "HIT");
});

test("verdict and MCP share the per-IP rate limit", async (t) => {
  const s = setup(t, { envOverrides: { RATE_LIMIT_MAX: "3" } });
  assert.equal((await s.verdict(TOKEN)).headers.get("X-RateLimit-Remaining"), "2");
  const tool = await s.rpc("tools/call", { name: "audit_program", arguments: { address: TOKEN } });
  assert.equal(tool.status, 200);
  assert.equal(tool.headers.get("X-RateLimit-Remaining"), "1");
  assert.equal((await s.rpc("tools/call", { name: "audit_program", arguments: { address: TOKEN } })).status, 200);

  const count = s.calls.length;
  for (const r of [
    await s.rpc("tools/call", { name: "audit_program", arguments: { address: TOKEN } }),
    await s.verdict(TOKEN),
  ]) {
    assert.equal(r.status, 429);
    assert.ok(r.headers.get("Retry-After"));
    assert.equal(r.headers.get("Access-Control-Allow-Origin"), "*");
  }
  assert.equal(s.calls.length, count);
});

test("MCP initializes, accepts notifications, lists tools, and answers ping", async (t) => {
  const s = setup(t);
  const init = {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "test-client", version: "1.0.0" },
  };
  const r = await s.rpc("initialize", init);
  assert.equal(r.status, 200);
  assert.match(r.headers.get("Content-Type"), /^application\/json/);
  assert.equal(r.headers.get("Mcp-Session-Id"), null);
  const body = await r.json();
  assert.equal(body.jsonrpc, "2.0");
  assert.equal(body.id, 1);
  assert.deepEqual(body.result, {
    protocolVersion: "2025-06-18",
    capabilities: { tools: { listChanged: false } },
    serverInfo: { name: "rootsvm", version: "0.1.2" },
    instructions: NOTE,
  });

  const newer = await (await s.rpc("initialize", { ...init, protocolVersion: "2099-01-01" })).json();
  assert.equal(newer.result.protocolVersion, "2025-11-25");
  assert.equal((await (await s.rpc("initialize", {})).json()).error.code, -32602);

  const notification = await s.post({ jsonrpc: "2.0", method: "notifications/initialized" });
  assert.equal(notification.status, 202);
  assert.equal(await notification.text(), "");

  const list = await (await s.rpc("tools/list", {}, { "MCP-Protocol-Version": "2025-06-18" })).json();
  assert.deepEqual(
    list.result.tools.map((tool) => tool.name),
    ["audit_program", "audit_mint", "proof_chain", "recent_changes"]
  );
  for (const tool of list.result.tools) {
    assert.equal(tool.inputSchema.type, "object");
    if (tool.name !== "recent_changes") {
      assert.deepEqual(tool.inputSchema.required, ["address"]);
      assert.equal(tool.inputSchema.properties.address.type, "string");
      assert.deepEqual(tool.inputSchema.properties.cluster.enum, ["mainnet", "devnet"]);
    }
    assert.equal(tool.annotations.readOnlyHint, true);
    assert.equal(tool.annotations.openWorldHint, true);
  }
  assert.deepEqual((await (await s.rpc("ping")).json()).result, {});
  assert.equal(s.calls.length, 0);
});

test("MCP tool calls return structured results or tool errors", async (t) => {
  const s = setup(t);
  const mint = (await s.call("audit_mint", { address: PYUSD })).result;
  assert.equal(mint.isError, false);
  assert.equal(mint.content.length, 1);
  assert.equal(mint.content[0].type, "text");
  assert.deepEqual(JSON.parse(mint.content[0].text), mint.structuredContent);
  assert.equal(mint.structuredContent.kind, "mint");

  const chain = (await s.call("proof_chain", { address: PROGRAM, cluster: "devnet" })).result;
  assert.equal(chain.isError, false);
  assert.equal(chain.structuredContent.program_id, PROGRAM);
  assert.equal(chain.structuredContent.cluster, "devnet");
  assert.ok(chain.structuredContent.links[0].evidence);

  for (const [name, args, message] of [
    ["audit_program", { address: USDC }, /is a mint, not a program/],
    ["audit_mint", { address: TOKEN }, /is a program, not a mint/],
    ["proof_chain", { address: USDC }, /is a mint, not a program/],
    ["audit_program", { address: "bad" }, /Invalid Solana address/],
    ["audit_program", { address: MISSING }, /not found/i],
    ["audit_program", {}, /address must be/],
    ["audit_program", { address: TOKEN, cluster: "testnet" }, /cluster must be/],
    ["audit_program", { address: TOKEN, cluster: null }, /cluster must be/],
    ["audit_program", { address: TOKEN, extra: true }, /Unknown argument/],
  ]) {
    const body = await s.call(name, args);
    assert.equal(body.result.isError, true, JSON.stringify(body));
    assert.match(body.result.content[0].text, message);
  }
  assert.equal((await s.call("unknown", { address: TOKEN })).error.code, -32602);
});

test("MCP rejects unsupported methods, malformed requests, batches, and oversized bodies", async (t) => {
  const s = setup(t);
  for (const method of ["GET", "DELETE"]) {
    const r = await s.get("/mcp", { method });
    assert.equal(r.status, 405);
    assert.equal(r.headers.get("Allow"), "POST, OPTIONS");
  }

  const malformed = await s.post("{");
  assert.equal(malformed.status, 400);
  assert.equal((await malformed.json()).error.code, -32700);

  const unknown = await (await s.rpc("resources/list")).json();
  assert.equal(unknown.error.code, -32601);

  const ping = { jsonrpc: "2.0", id: 1, method: "ping" };
  for (const body of [[ping], [], { jsonrpc: "1.0", id: 1, method: "ping" }, { ...ping, id: null }, "null"]) {
    const r = await s.post(typeof body === "string" ? body : JSON.stringify(body));
    assert.equal(r.status, 400);
    assert.equal((await r.json()).error.code, -32600);
  }
  assert.equal((await (await s.rpc("ping", [])).json()).error.code, -32602);

  const large = await s.post(JSON.stringify({ ...ping, params: { data: "x".repeat(17000) } }));
  assert.equal(large.status, 413);

  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array(10000));
      controller.enqueue(new Uint8Array(10000));
      controller.close();
    },
  });
  const streamed = await worker.fetch(
    new Request("https://rootsvm.com/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: stream,
      duplex: "half",
    }),
    s.env
  );
  assert.equal(streamed.status, 413);

  assert.equal((await s.post(ping, { "Content-Type": "text/plain" })).status, 415);
  assert.equal((await s.post(ping, { "MCP-Protocol-Version": "1900-01-01" })).status, 400);
  assert.equal(s.calls.length, 0);
});

test("llms.txt is plain text and does not change robots.txt or the sitemap", async (t) => {
  const s = setup(t);
  const r = await s.get("/llms.txt");
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("Content-Type"), "text/plain; charset=utf-8");
  const text = await r.text();
  for (const expected of [
    "https://rootsvm.com/api/v1/verdict?address=",
    "https://rootsvm.com/mcp",
    "audit_program",
    "audit_mint",
    "proof_chain",
    NOTE,
  ]) {
    assert.ok(text.includes(expected), expected);
  }
  const head = await s.get("/llms.txt", { method: "HEAD" });
  assert.equal(head.status, 200);
  assert.equal(head.headers.get("Content-Type"), "text/plain; charset=utf-8");
  assert.equal(await head.text(), "");

  const robots = await s.get("/robots.txt");
  assert.equal(await robots.text(), fixture("site/robots.txt").toString());
  const sitemap = await s.get("/sitemap.xml");
  assert.equal(sitemap.headers.get("Content-Type"), "application/xml");
  assert.equal(await sitemap.text(), fixture("site/sitemap.xml").toString());
});
