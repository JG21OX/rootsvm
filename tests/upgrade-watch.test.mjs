import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import worker, { resetRateLimits } from "../worker/index.js";
import {
  ACCOUNTS_PER_CALL,
  CHANGES_KEY,
  STATE_KEY,
  changesRss,
  diffSnapshots,
  runUpgradeWatch,
} from "../worker/watch.js";
import { WATCH_MINTS, WATCH_PROGRAMS } from "../worker/watch-registry.js";
import { SPL_TOKEN_PROGRAM, TOKEN_2022_PROGRAM } from "../worker/mint.js";
import { base58Decode, base58Encode } from "../site/sbpf.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const LOADER = "BPFLoaderUpgradeab1e11111111111111111111111";
const key = (fill) => base58Encode(new Uint8Array(32).fill(fill));
const AUTH_A = key(21);
const AUTH_B = key(22);

function programDataHeader(slot, authority) {
  const data = Buffer.alloc(45);
  data.writeUInt32LE(3, 0);
  data.writeBigUInt64LE(BigInt(slot), 4);
  if (authority) {
    data[12] = 1;
    Buffer.from(base58Decode(authority)).copy(data, 13);
  }
  return data;
}

function splMint({ mintAuthority = null, freezeAuthority = null, supply = 1000n, decimals = 6 } = {}) {
  const data = Buffer.alloc(82);
  if (mintAuthority) {
    data.writeUInt32LE(1, 0);
    Buffer.from(base58Decode(mintAuthority)).copy(data, 4);
  }
  data.writeBigUInt64LE(supply, 36);
  data[44] = decimals;
  data[45] = 1;
  if (freezeAuthority) {
    data.writeUInt32LE(1, 46);
    Buffer.from(base58Decode(freezeAuthority)).copy(data, 50);
  }
  return data;
}

// Baseline chain state: every registry program deployed at slot 100 with AUTH_A, every mint with AUTH_A as mint authority.
function chainState() {
  const accounts = {};
  for (const p of WATCH_PROGRAMS) accounts[p.programdata] = { owner: LOADER, data: programDataHeader(100, AUTH_A) };
  for (const m of WATCH_MINTS) {
    accounts[m.address] = { owner: SPL_TOKEN_PROGRAM, data: splMint({ mintAuthority: AUTH_A, freezeAuthority: AUTH_B }) };
  }
  const pyusd = WATCH_MINTS.find((m) => m.symbol === "PYUSD");
  accounts[pyusd.address] = {
    owner: TOKEN_2022_PROGRAM,
    data: fs.readFileSync(path.join(ROOT, "tests/fixtures/pyusd-mint.bin")),
  };
  return accounts;
}

function memoryKv() {
  const store = new Map();
  return {
    store,
    reads: 0,
    writes: 0,
    async get(k) {
      this.reads++;
      return store.has(k) ? store.get(k) : null;
    },
    async put(k, v) {
      this.writes++;
      store.set(k, v);
    },
  };
}

function rpcMock(accounts, { fail = false } = {}) {
  const calls = [];
  const impl = async (url, init) => {
    const body = JSON.parse(init.body);
    calls.push(body);
    if (fail) return new Response("unavailable", { status: 503 });
    assert.equal(body.method, "getMultipleAccounts");
    const [keys, opts] = body.params;
    assert.ok(keys.length <= ACCOUNTS_PER_CALL);
    const value = keys.map((k) => {
      const acct = accounts[k];
      if (!acct) return null;
      let data = Buffer.from(acct.data);
      if (opts.dataSlice) data = data.subarray(opts.dataSlice.offset, opts.dataSlice.offset + opts.dataSlice.length);
      return { owner: acct.owner, executable: false, lamports: 1, data: [data.toString("base64"), "base64"] };
    });
    return Response.json({ jsonrpc: "2.0", id: 1, result: { context: { slot: 5000 }, value } });
  };
  return { impl, calls };
}

function assets() {
  return {
    fetch: async (req) => {
      const name = new URL(req.url).pathname.slice(1) || "index.html";
      const file = path.join(ROOT, "site", name);
      if (!fs.existsSync(file) || !fs.statSync(file).isFile()) return new Response("not found", { status: 404 });
      return new Response(req.method === "HEAD" ? null : fs.readFileSync(file));
    },
  };
}

async function run(kv, accounts, opts = {}) {
  const rpc = rpcMock(accounts, opts);
  const result = await runUpgradeWatch(
    { WATCH: kv },
    { rpcUrls: ["https://rpc.example.test"], fetchImpl: rpc.impl, now: opts.now || new Date("2026-12-30T07:00:00Z") }
  );
  return { result, calls: rpc.calls };
}

test("watch registry matches site/data/scorecard.json and site/data/mints.json", () => {
  const scorecard = JSON.parse(fs.readFileSync(path.join(ROOT, "site/data/scorecard.json"), "utf8"));
  const programs = scorecard.reports.flatMap((r) => r.programs);
  assert.equal(WATCH_PROGRAMS.length, 352);
  assert.deepEqual(
    WATCH_PROGRAMS.map((p) => [p.address, p.name, p.programdata]),
    programs.map((p) => [p.program, p.name, p.programdata])
  );
  const mints = JSON.parse(fs.readFileSync(path.join(ROOT, "site/data/mints.json"), "utf8")).mints;
  assert.equal(WATCH_MINTS.length, 14);
  assert.deepEqual(
    WATCH_MINTS.map((m) => [m.address, m.name, m.symbol]),
    mints.map((m) => [m.address, m.name, m.symbol])
  );
});

test("first run stores a baseline for all 366 entries without reporting changes", async () => {
  const kv = memoryKv();
  const { result, calls } = await run(kv, chainState());
  assert.equal(result.baseline, true);
  assert.equal(result.programs, 352);
  assert.equal(result.mints, 14);
  assert.equal(result.changes, 0);
  assert.equal(calls.length, 5);
  assert.equal(result.rpcCalls, 5);
  assert.equal(kv.writes, 1);
  assert.equal(kv.store.has(CHANGES_KEY), false);
  const state = JSON.parse(kv.store.get(STATE_KEY));
  assert.equal(state.baseline_at, "2026-12-30T07:00:00.000Z");
  assert.equal(Object.keys(state.programs).length, 352);
  assert.equal(state.programs[WATCH_PROGRAMS[0].address].deployed_slot, 100);
  assert.equal(state.programs[WATCH_PROGRAMS[0].address].upgrade_authority, AUTH_A);
  const pyusd = state.mints[WATCH_MINTS.find((m) => m.symbol === "PYUSD").address];
  assert.ok(Object.keys(pyusd.extension_authorities).length > 0);
});

test("an unchanged second run records no changes and writes only the snapshot", async () => {
  const kv = memoryKv();
  await run(kv, chainState());
  const { result } = await run(kv, chainState(), { now: new Date("2026-12-31T07:00:00Z") });
  assert.equal(result.baseline, false);
  assert.equal(result.changes, 0);
  assert.equal(kv.writes, 2);
  const state = JSON.parse(kv.store.get(STATE_KEY));
  assert.equal(state.baseline_at, "2026-12-30T07:00:00.000Z");
  assert.equal(state.checked_at, "2026-12-31T07:00:00.000Z");
});

test("program upgrades, authority changes, freezes, and closures are recorded", async () => {
  const kv = memoryKv();
  const accounts = chainState();
  await run(kv, accounts);
  const [upgraded, authority, frozen, closed] = WATCH_PROGRAMS;
  accounts[upgraded.programdata] = { owner: LOADER, data: programDataHeader(200, AUTH_A) };
  accounts[authority.programdata] = { owner: LOADER, data: programDataHeader(100, AUTH_B) };
  accounts[frozen.programdata] = { owner: LOADER, data: programDataHeader(100, null) };
  delete accounts[closed.programdata];
  const { result } = await run(kv, accounts, { now: new Date("2026-12-31T07:00:00Z") });
  assert.equal(result.changes, 4);
  const log = JSON.parse(kv.store.get(CHANGES_KEY)).changes;
  const byAddress = Object.fromEntries(log.map((c) => [c.address, c]));
  assert.equal(byAddress[upgraded.address].type, "program_upgraded");
  assert.deepEqual(byAddress[upgraded.address].after, { deployed_slot: 200 });
  assert.equal(byAddress[authority.address].type, "upgrade_authority_changed");
  assert.deepEqual(byAddress[authority.address].after, { upgrade_authority: AUTH_B });
  assert.equal(byAddress[frozen.address].type, "program_frozen");
  assert.equal(byAddress[closed.address].type, "program_closed");
  assert.equal(byAddress[closed.address].kind, "program");
  assert.equal(log[0].detected_at, "2026-12-31T07:00:00.000Z");

  // Still closed the next day: no repeated closure.
  const again = await run(kv, accounts, { now: new Date("2027-01-01T07:00:00Z") });
  assert.equal(again.result.changes, 0);

  // Redeployed at a new slot: reported as an upgrade.
  accounts[closed.programdata] = { owner: LOADER, data: programDataHeader(300, AUTH_A) };
  const restored = await run(kv, accounts, { now: new Date("2027-01-02T07:00:00Z") });
  assert.equal(restored.result.changes, 1);
  assert.equal(JSON.parse(kv.store.get(CHANGES_KEY)).changes[0].type, "program_upgraded");
});

test("mint and freeze authority changes and revocations are recorded", async () => {
  const kv = memoryKv();
  const accounts = chainState();
  await run(kv, accounts);
  const [changed, revoked, freezeChanged, freezeRevoked] = [1, 2, 4, 5].map((i) => WATCH_MINTS[i]);
  accounts[changed.address] = { owner: SPL_TOKEN_PROGRAM, data: splMint({ mintAuthority: AUTH_B, freezeAuthority: AUTH_B }) };
  accounts[revoked.address] = { owner: SPL_TOKEN_PROGRAM, data: splMint({ freezeAuthority: AUTH_B }) };
  accounts[freezeChanged.address] = { owner: SPL_TOKEN_PROGRAM, data: splMint({ mintAuthority: AUTH_A, freezeAuthority: AUTH_A }) };
  accounts[freezeRevoked.address] = { owner: SPL_TOKEN_PROGRAM, data: splMint({ mintAuthority: AUTH_A }) };
  const { result } = await run(kv, accounts);
  assert.equal(result.changes, 4);
  const types = Object.fromEntries(JSON.parse(kv.store.get(CHANGES_KEY)).changes.map((c) => [c.address, c.type]));
  assert.equal(types[changed.address], "mint_authority_changed");
  assert.equal(types[revoked.address], "mint_authority_revoked");
  assert.equal(types[freezeChanged.address], "freeze_authority_changed");
  assert.equal(types[freezeRevoked.address], "freeze_authority_revoked");
});

test("supply changes alone are not recorded", async () => {
  const kv = memoryKv();
  const accounts = chainState();
  await run(kv, accounts);
  const m = WATCH_MINTS[1];
  accounts[m.address] = { owner: SPL_TOKEN_PROGRAM, data: splMint({ mintAuthority: AUTH_A, freezeAuthority: AUTH_B, supply: 5n }) };
  const { result } = await run(kv, accounts);
  assert.equal(result.changes, 0);
});

test("Token-2022 extension authority changes are recorded", async () => {
  const kv = memoryKv();
  const accounts = chainState();
  await run(kv, accounts);
  const pyusd = WATCH_MINTS.find((m) => m.symbol === "PYUSD");
  const data = Buffer.from(accounts[pyusd.address].data);
  // PermanentDelegate (type 12) delegate key: find the TLV entry and change its first byte.
  let o = 166;
  let found = false;
  while (o + 4 <= data.length) {
    const type = data.readUInt16LE(o);
    const len = data.readUInt16LE(o + 2);
    if (type === 0) break;
    if (type === 12) {
      data[o + 4] ^= 0xff;
      found = true;
      break;
    }
    o += 4 + len;
  }
  assert.ok(found, "PYUSD fixture has a PermanentDelegate extension");
  accounts[pyusd.address] = { owner: TOKEN_2022_PROGRAM, data };
  const { result } = await run(kv, accounts);
  assert.equal(result.changes, 1);
  const change = JSON.parse(kv.store.get(CHANGES_KEY)).changes[0];
  assert.equal(change.type, "extension_authority_changed");
  assert.deepEqual(Object.keys(change.after), ["PermanentDelegate.delegate"]);
});

test("entries added to the registry after the baseline are recorded without a change", () => {
  const current = { programs: {}, mints: {} };
  for (const p of WATCH_PROGRAMS) current.programs[p.address] = { closed: false, deployed_slot: 100, upgrade_authority: AUTH_A };
  for (const m of WATCH_MINTS) {
    current.mints[m.address] = { closed: false, mint_authority: null, freeze_authority: null, supply: "0", decimals: 6, extension_authorities: {} };
  }
  const previous = { programs: { ...current.programs }, mints: { ...current.mints } };
  delete previous.programs[WATCH_PROGRAMS[0].address];
  const { changes, next } = diffSnapshots(previous, current, { checked_at: "x", slot: 1 });
  assert.equal(changes.length, 0);
  assert.ok(next.programs[WATCH_PROGRAMS[0].address]);
});

test("a failed RPC call leaves the stored snapshot unchanged", async () => {
  const kv = memoryKv();
  await run(kv, chainState());
  const before = kv.store.get(STATE_KEY);
  await assert.rejects(run(kv, chainState(), { fail: true }));
  assert.equal(kv.store.get(STATE_KEY), before);
  assert.equal(kv.writes, 1);
});

test("batches stay within 100 accounts and five RPC calls", async () => {
  const kv = memoryKv();
  const { calls } = await run(kv, chainState());
  const sizes = calls.map((c) => c.params[0].length);
  assert.deepEqual(sizes, [100, 100, 100, 52, 14]);
  assert.deepEqual(calls[0].params[1].dataSlice, { offset: 0, length: 45 });
  assert.equal(calls[4].params[1].dataSlice, undefined);
});

function envWith(kv) {
  return { WATCH: kv, ASSETS: assets() };
}

async function get(pathname, kv, init) {
  resetRateLimits();
  return worker.fetch(new Request("https://rootsvm.com" + pathname, init), envWith(kv), { waitUntil() {} });
}

async function seededKv() {
  const kv = memoryKv();
  const accounts = chainState();
  await run(kv, accounts);
  accounts[WATCH_PROGRAMS[0].programdata] = { owner: LOADER, data: programDataHeader(200, AUTH_A) };
  accounts[WATCH_MINTS[1].address] = { owner: SPL_TOKEN_PROGRAM, data: splMint({ freezeAuthority: AUTH_B }) };
  await run(kv, accounts, { now: new Date("2026-12-31T07:00:00Z") });
  return kv;
}

test("/api/v1/changes returns the change log with CORS and caching", async () => {
  const kv = await seededKv();
  const res = await get("/api/v1/changes", kv);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
  assert.equal(res.headers.get("Cache-Control"), "public, max-age=300");
  const body = await res.json();
  assert.equal(body.schema_version, "1");
  assert.equal(body.watched.programs, 352);
  assert.equal(body.watched.mints, 14);
  assert.equal(body.count, 2);
  assert.equal(body.changes[0].label.length > 0, true);
  assert.match(body.changes[0].report_url, /^https:\/\/rootsvm\.com\/(program|mint)\//);

  const limited = await (await get("/api/v1/changes?limit=1", kv)).json();
  assert.equal(limited.count, 1);
  assert.equal((await get("/api/v1/changes?limit=0", kv)).status, 400);
  assert.equal((await get("/api/v1/changes?limit=abc", kv)).status, 400);
  assert.equal((await get("/api/v1/changes", kv, { method: "POST" })).status, 405);
  const options = await get("/api/v1/changes", kv, { method: "OPTIONS" });
  assert.equal(options.status, 204);
});

test("/api/v1/changes is empty before the first run", async () => {
  const body = await (await get("/api/v1/changes", memoryKv())).json();
  assert.equal(body.checked_at, null);
  assert.deepEqual(body.changes, []);
});

test("/changes.xml is valid RSS 2.0 with one item per change", async () => {
  const kv = await seededKv();
  const res = await get("/changes.xml", kv);
  assert.equal(res.status, 200);
  assert.match(res.headers.get("Content-Type"), /application\/rss\+xml/);
  const xml = await res.text();
  assert.match(xml, /^<\?xml version="1\.0" encoding="UTF-8"\?>\n<rss version="2\.0"/);
  assert.equal((xml.match(/<item>/g) || []).length, 2);
  assert.equal((xml.match(/<\/item>/g) || []).length, 2);
  for (const tag of ["title", "link", "description"]) assert.match(xml, new RegExp("<channel>[\\s\\S]*<" + tag + ">"));
  assert.match(xml, /<pubDate>[A-Z][a-z]{2}, \d\d [A-Z][a-z]{2} \d{4} \d\d:\d\d:\d\d GMT<\/pubDate>/);
  const stripped = xml.replace(/<!\[CDATA\[[\s\S]*?\]\]>/g, "");
  assert.doesNotMatch(stripped.replace(/&(amp|lt|gt|quot|apos);/g, ""), /&/);
  const tags = [...stripped.matchAll(/<(\/)?([A-Za-z][\w:.-]*)(\s[^>]*?)?(\/)?>/g)];
  const stack = [];
  for (const [, close, name, , self] of tags) {
    if (self) continue;
    if (close) assert.equal(stack.pop(), name);
    else stack.push(name);
  }
  assert.deepEqual(stack, []);
  if (fs.existsSync("/usr/bin/xmllint")) {
    const { execFileSync } = await import("node:child_process");
    fs.writeFileSync("/tmp/rootsvm-changes.xml", xml);
    execFileSync("/usr/bin/xmllint", ["--noout", "/tmp/rootsvm-changes.xml"]);
  }
});

test("RSS escapes XML special characters", () => {
  const xml = changesRss({
    state: null,
    changes: [
      {
        kind: "program",
        address: WATCH_PROGRAMS[0].address,
        name: "A & B <C>",
        type: "program_upgraded",
        detected_at: "2026-12-31T07:00:00.000Z",
        slot: 1,
        before: { deployed_slot: 1 },
        after: { deployed_slot: 2 },
      },
    ],
  });
  assert.match(xml, /<title>Program upgraded: A &amp; B &lt;C&gt;<\/title>/);
});

test("the changes page is a static asset with the site header and footer", () => {
  const html = fs.readFileSync(path.join(ROOT, "site/changes/index.html"), "utf8");
  assert.match(html, /<h1>Registry changes<\/h1>/);
  assert.match(html, /src="\/changes\.js"/);
});

function mcp(body, kv) {
  return get("/mcp", kv, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
    body: JSON.stringify(body),
  });
}

test("MCP lists and runs recent_changes", async () => {
  const kv = await seededKv();
  const list = await (await mcp({ jsonrpc: "2.0", id: 1, method: "tools/list" }, kv)).json();
  const tool = list.result.tools.find((t) => t.name === "recent_changes");
  assert.ok(tool);
  assert.equal(tool.annotations.readOnlyHint, true);
  assert.equal(tool.inputSchema.required, undefined);

  const call = await (
    await mcp({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "recent_changes", arguments: {} } }, kv)
  ).json();
  assert.equal(call.result.isError, false);
  assert.equal(call.result.structuredContent.count, 2);
  assert.deepEqual(JSON.parse(call.result.content[0].text), call.result.structuredContent);

  const one = await (
    await mcp({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "recent_changes", arguments: { limit: 1 } } }, kv)
  ).json();
  assert.equal(one.result.structuredContent.count, 1);

  for (const args of [{ limit: 0 }, { limit: 500 }, { address: "x" }, { limit: 1.5 }]) {
    const bad = await (
      await mcp({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "recent_changes", arguments: args } }, kv)
    ).json();
    assert.equal(bad.result.isError, true, JSON.stringify(args));
  }
});

test("scheduled handler runs the watch and stores the baseline", async () => {
  const kv = memoryKv();
  const accounts = chainState();
  const rpc = rpcMock(accounts);
  const original = globalThis.fetch;
  globalThis.fetch = rpc.impl;
  const pending = [];
  try {
    resetRateLimits();
    await worker.scheduled({ cron: "0 7 * * *" }, { WATCH: kv, SOLANA_RPC_URL: "https://rpc.example.test" }, {
      waitUntil: (p) => pending.push(p),
    });
    await Promise.all(pending);
  } finally {
    globalThis.fetch = original;
  }
  assert.equal(rpc.calls.length, 5);
  assert.equal(kv.writes, 1);
  assert.equal(Object.keys(JSON.parse(kv.store.get(STATE_KEY)).programs).length, 352);
});
