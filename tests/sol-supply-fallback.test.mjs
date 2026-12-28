// Node tests for native SOL supply rendering and the Mainnet snapshot fallback.
import { test, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import { applyNativeSolSupply } from "../worker/mint.js";

const SOL = "So11111111111111111111111111111111111111112";
const snapshot = JSON.parse(fs.readFileSync(new URL("../site/data/mints.json", import.meta.url), "utf8"));
const solEntry = snapshot.mints.find((m) => m.address === SOL);
const escapeRe = (value) => String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const snapshotSupplyPrefix = String(solEntry.supply_ui).split(".")[0];
const snapshotSupplyShort = snapshotSupplyPrefix + "." + String(solEntry.supply_ui).split(".")[1].slice(0, 2);
const snapshotUtc = new Date(snapshot.generated_at.utc);
const snapshotDateLabel =
  snapshotUtc.toLocaleString("en-US", { month: "short", day: "numeric", year: "numeric", timeZone: "UTC" }) +
  ", " +
  snapshotUtc.toISOString().slice(11, 16) +
  " UTC";

let counter = 0;
let originalFetch;
let originalWindow;

beforeEach(() => {
  originalFetch = globalThis.fetch;
  originalWindow = globalThis.window;
  globalThis.window = { location: { origin: "https://rootsvm.com" } };
});

afterEach(() => {
  globalThis.fetch = originalFetch;
  if (originalWindow === undefined) delete globalThis.window;
  else globalThis.window = originalWindow;
});

async function freshModule() {
  counter += 1;
  return import("../site/mint-report.js?sol-snapshot=" + counter);
}

function unavailable(cluster = "mainnet") {
  const base = { kind: "mint", cluster, mint: SOL, symbol: "SOL", decimals: 9, supply_raw: "0", supply_ui: "0.000000000" };
  return { ...base, ...applyNativeSolSupply(base, null) };
}

function live(cluster = "mainnet") {
  const base = unavailable(cluster);
  return { ...base, ...applyNativeSolSupply(base, { total: "640000001250000000", circulating: "596000000000000000", slot: 486800000 }) };
}

function supplyCard(html) {
  const cards = html.match(/<div class="wb-stat"><div class="s-label">[\s\S]*?<\/div><div class="s-val">[\s\S]*?<\/div><div class="s-sub">[\s\S]*?<\/div><\/div>/g) || [];
  return cards.find((c) => /<div class="s-label">(Native Supply|Supply)<\/div>/.test(c)) || "";
}

function mockSnapshot(data = snapshot) {
  const calls = [];
  globalThis.fetch = async (url) => {
    calls.push(String(url));
    return new Response(JSON.stringify(data), { status: 200, headers: { "content-type": "application/json" } });
  };
  return calls;
}

test("live native SOL supply takes precedence over the Mainnet snapshot", async () => {
  const m = await freshModule();
  const calls = mockSnapshot();
  for (const cluster of ["mainnet", "devnet"]) {
    const d = live(cluster);
    assert.equal(await m.loadNativeSolSnapshot(d), null);
    const html = m.renderMintReport(d, snapshot);
    const card = supplyCard(html);
    assert.match(card, /640,000,001\.250000000 SOL/);
    assert.match(card, /Live native SOL · uncapped/);
    assert.ok(!html.includes(snapshotSupplyPrefix), "snapshot supply must not be shown");
    assert.doesNotMatch(html, /Supply details/);
  }

  const alias = { ...unavailable(), native_supply_ui: "641,000,000.00" };
  assert.equal(await m.loadNativeSolSnapshot(alias), null);
  assert.match(supplyCard(m.renderMintReport(alias, snapshot)), /641,000,000\.00 SOL/);
  assert.deepEqual(calls, []);
});

test("Mainnet shows the formatted, dated snapshot when live native SOL supply is unavailable", async () => {
  const m = await freshModule();
  const calls = mockSnapshot();
  const d = unavailable();
  const original = structuredClone(d);
  const [first, second] = await Promise.all([m.loadNativeSolSnapshot(d), m.loadNativeSolSnapshot(d)]);
  assert.deepEqual(first, snapshot);
  assert.equal(first, second);
  assert.equal(await m.loadNativeSolSnapshot(d), first);
  assert.deepEqual(calls, ["/data/mints.json"]);

  const html = m.renderMintReport(d, first);
  const card = supplyCard(html);
  assert.match(card, new RegExp(escapeRe(snapshotSupplyShort) + " SOL"));
  assert.match(card, /Native SOL · snapshot/);
  assert.ok(card.includes(snapshotDateLabel), snapshotDateLabel);
  assert.ok(card.includes(`datetime="${snapshot.generated_at.utc}"`));
  assert.doesNotMatch(card, /Live native SOL/);
  assert.match(html, /Supply details/);
  assert.ok(html.includes(solEntry.native_supply.total_ui + " SOL"));
  assert.deepEqual(d, original);

  const missing = unavailable();
  delete missing.native_supply;
  assert.match(supplyCard(m.renderMintReport(missing, first)), new RegExp(escapeRe(snapshotSupplyShort) + " SOL"));
});

test("Devnet never shows the Mainnet SOL snapshot", async () => {
  const m = await freshModule();
  const calls = mockSnapshot();
  globalThis.window.RootSVMMintsSnapshot = Promise.resolve(snapshot);
  const d = unavailable("devnet");
  assert.equal(await m.loadNativeSolSnapshot(d), null);
  const html = m.renderMintReport(d, snapshot);
  assert.match(supplyCard(html), /Native SOL \(uncapped\)/);
  assert.ok(!html.includes(snapshotSupplyPrefix), "snapshot supply must not be shown");
  assert.doesNotMatch(html, /Supply details/);
  assert.deepEqual(calls, []);
});

test("native SOL fallback reuses the registry data already loaded by the page", async () => {
  const m = await freshModule();
  const calls = mockSnapshot();
  globalThis.window.RootSVMMintsSnapshot = Promise.resolve(snapshot);
  const d = unavailable();
  assert.equal(await m.loadNativeSolSnapshot(d), snapshot);
  assert.equal(await m.loadNativeSolSnapshot(d), snapshot);
  assert.deepEqual(calls, []);
});

test("unavailable or invalid snapshot data keeps the default native SOL fallback", async () => {
  const d = unavailable();
  const responses = [
    async () => new Response("missing", { status: 404 }),
    async () => new Response("not json", { status: 200 }),
    async () => { throw new Error("network error"); },
    async () => new Response(JSON.stringify({ ...snapshot, mints: [] }), { status: 200 }),
    async () => new Response(JSON.stringify({ ...snapshot, generated_at: null }), { status: 200 }),
    async () => new Response(JSON.stringify({ ...snapshot, cluster: "devnet" }), { status: 200 }),
  ];
  for (const response of responses) {
    const m = await freshModule();
    globalThis.fetch = response;
    const loaded = await m.loadNativeSolSnapshot(d);
    assert.equal(loaded, null);
    assert.match(supplyCard(m.renderMintReport(d, loaded)), /Native SOL \(uncapped\)/);
  }

  const m = await freshModule();
  globalThis.fetch = async () => { throw new Error("network error"); };
  assert.equal(await m.loadNativeSolSnapshot(d), null);
  const calls = mockSnapshot();
  assert.deepEqual(await m.loadNativeSolSnapshot(d), snapshot);
  assert.equal(calls.length, 1);
});

test("snapshot date comes from the registry and non-native tokens are unchanged", async () => {
  const m = await freshModule();
  const calls = mockSnapshot();
  const alternate = { ...snapshot, generated_at: undefined, audited_at: "2027-01-02T03:04:05Z" };
  assert.match(supplyCard(m.renderMintReport(unavailable(), alternate)), /Jan 2, 2027, 03:04 UTC/);

  const token = { kind: "mint", cluster: "mainnet", mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", symbol: "USDC", decimals: 6, supply_raw: "123000000", supply_ui: "123.000000" };
  assert.equal(await m.loadNativeSolSnapshot(token), null);
  const html = m.renderMintReport(token, snapshot);
  assert.match(supplyCard(html), /123\.000000 USDC/);
  assert.match(supplyCard(html), /Raw: 123000000/);
  assert.doesNotMatch(html, /Supply details/);
  assert.deepEqual(calls, []);
});
