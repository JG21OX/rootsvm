// Node tests for the RootSVM Live Auditor Mainnet | Devnet cluster selection.
// Run: node --test tests/

import { test } from "node:test";
import assert from "node:assert/strict";

import worker, { deriveHeliusDevnetUrl, parseCluster, resolveRpcUrls } from "../worker/index.js";
import { clusterOf, clusterQuery, explorerUrl } from "../site/mint-report.js";

const DEVNET_USDC = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU";
const DEVNET_SWITCHBOARD = "SBondMDrcV3K4kxZR1HNVT7osZxAHVHgYXL5Ze1oMUv";
const MAINNET_USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const env = { ASSETS: { fetch: async () => new Response("asset") } };

test("cluster parameter validation", () => {
  assert.equal(parseCluster(null), "mainnet");
  assert.equal(parseCluster(""), "mainnet");
  assert.equal(parseCluster("mainnet"), "mainnet");
  assert.equal(parseCluster("devnet"), "devnet");
  assert.equal(parseCluster(" Devnet "), "devnet");
  assert.equal(parseCluster("testnet"), null);
  assert.equal(parseCluster("mainnet-beta"), null);
});

test("invalid cluster returns HTTP 400 with a clear JSON error", async () => {
  const r = await worker.fetch(new Request("https://rootsvm.com/api/audit?program=" + MAINNET_USDC + "&cluster=testnet"), env);
  assert.equal(r.status, 400);
  const body = await r.json();
  assert.match(body.error, /Invalid cluster/);
  assert.match(body.error, /devnet/);
});

test("Helius Mainnet RPC URL derives the Helius Devnet RPC URL and preserves the API key", () => {
  assert.equal(
    deriveHeliusDevnetUrl("https://mainnet.helius-rpc.com/?api-key=abc-123"),
    "https://devnet.helius-rpc.com/?api-key=abc-123"
  );
  assert.equal(deriveHeliusDevnetUrl("https://mainnet.helius-rpc.com"), "https://devnet.helius-rpc.com/");
  assert.equal(deriveHeliusDevnetUrl("https://api.mainnet-beta.solana.com"), null);
  assert.equal(deriveHeliusDevnetUrl("not a url"), null);
  assert.equal(deriveHeliusDevnetUrl("6f1c2d3e-0000-0000-0000-000000000000"), null);
});

test("RPC URL resolution by cluster ignores non-HTTP secret values", () => {
  assert.deepEqual(resolveRpcUrls({}, "mainnet"), [
    "https://solana-rpc.publicnode.com",
    "https://api.mainnet-beta.solana.com",
  ]);
  assert.deepEqual(resolveRpcUrls({ SOLANA_RPC_URL: "https://mainnet.helius-rpc.com/?api-key=k" }, "mainnet"), [
    "https://mainnet.helius-rpc.com/?api-key=k",
    "https://solana-rpc.publicnode.com",
    "https://api.mainnet-beta.solana.com",
  ]);
  assert.deepEqual(resolveRpcUrls({ SOLANA_RPC_URL: "raw-key-without-scheme" }, "mainnet"), [
    "https://solana-rpc.publicnode.com",
    "https://api.mainnet-beta.solana.com",
  ]);
  assert.deepEqual(resolveRpcUrls({ SOLANA_RPC_URL: "https://mainnet.helius-rpc.com/?api-key=k" }, "devnet"), [
    "https://devnet.helius-rpc.com/?api-key=k",
    "https://api.devnet.solana.com",
    "https://solana-devnet-rpc.publicnode.com",
  ]);
  assert.deepEqual(
    resolveRpcUrls(
      { SOLANA_DEVNET_RPC_URL: "https://devnet.example.com/rpc", SOLANA_RPC_URL: "https://mainnet.helius-rpc.com/?api-key=k" },
      "devnet"
    ),
    [
      "https://devnet.example.com/rpc",
      "https://devnet.helius-rpc.com/?api-key=k",
      "https://api.devnet.solana.com",
      "https://solana-devnet-rpc.publicnode.com",
    ]
  );
  assert.deepEqual(resolveRpcUrls({ SOLANA_RPC_URL: "https://rpc.example.com" }, "devnet"), [
    "https://api.devnet.solana.com",
    "https://solana-devnet-rpc.publicnode.com",
  ]);
});

test("Devnet audits route to the derived Helius Devnet endpoint and skip OtterSec", async () => {
  const original = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push(String(url));
    if (String(url).includes("verify.osec.io")) return new Response("{}", { status: 500 });
    const body = JSON.parse(init.body);
    return new Response(
      JSON.stringify({ jsonrpc: "2.0", id: 1, result: { context: { slot: 1 }, value: null } }),
      { status: 200, headers: { "content-type": "application/json" } }
    );
  };
  try {
    const r = await worker.fetch(
      new Request("https://rootsvm.com/api/audit?program=" + DEVNET_SWITCHBOARD + "&cluster=devnet"),
      { ...env, SOLANA_RPC_URL: "https://mainnet.helius-rpc.com/?api-key=k" }
    );
    assert.equal(r.status, 404);
    const body = await r.json();
    assert.equal(body.cluster, "devnet");
    assert.match(body.error, /devnet/);
    assert.equal(calls[0], "https://devnet.helius-rpc.com/?api-key=k");
    assert.ok(!calls.some((u) => u.includes("verify.osec.io")), "OtterSec must not be queried on Devnet");
    assert.ok(!calls.some((u) => u.includes("mainnet")), "Devnet audit must not query Mainnet RPC");
  } finally {
    globalThis.fetch = original;
  }
});

test("Solana Explorer URLs include ?cluster=devnet only for Devnet", () => {
  assert.equal(explorerUrl(DEVNET_USDC, "devnet"), "https://explorer.solana.com/address/" + DEVNET_USDC + "?cluster=devnet");
  assert.equal(explorerUrl(MAINNET_USDC, "mainnet"), "https://explorer.solana.com/address/" + MAINNET_USDC);
  assert.equal(explorerUrl(MAINNET_USDC, undefined), "https://explorer.solana.com/address/" + MAINNET_USDC);
  assert.equal(clusterQuery("devnet"), "?cluster=devnet");
  assert.equal(clusterQuery("mainnet"), "");
  assert.equal(clusterOf({ cluster: "devnet" }), "devnet");
  assert.equal(clusterOf({}), "mainnet");
});

test("live Devnet RPC: Devnet USDC mint audit", async () => {
  const r = await worker.fetch(
    new Request("https://rootsvm.com/api/audit?program=" + DEVNET_USDC + "&cluster=devnet"),
    env
  );
  const body = await r.json();
  assert.equal(r.status, 200, JSON.stringify(body));
  assert.equal(body.cluster, "devnet");
  assert.equal(body.kind, "mint");
  assert.equal(body.token_program, "SPL Token");
  assert.equal(body.decimals, 6);
  assert.ok(body.rpc_slot > 400000000);
});

test("live Devnet RPC: Switchboard On-Demand program audit", async () => {
  const r = await worker.fetch(
    new Request("https://rootsvm.com/api/audit?program=" + DEVNET_SWITCHBOARD + "&cluster=devnet"),
    env
  );
  const body = await r.json();
  assert.equal(r.status, 200, JSON.stringify(body));
  assert.equal(body.cluster, "devnet");
  assert.equal(body.kind, "program");
  assert.equal(body.verified_build.status, "not_applicable");
  assert.equal(body.verified_build.note, "OtterSec Verified Builds indexes Solana Mainnet only.");
  assert.ok(body.post_quantum && body.post_quantum.status);
});

test("live Mainnet RPC: default cluster is mainnet and responses carry cluster", async () => {
  const r = await worker.fetch(new Request("https://rootsvm.com/api/audit?program=" + MAINNET_USDC), env);
  const body = await r.json();
  assert.equal(r.status, 200, JSON.stringify(body));
  assert.equal(body.cluster, "mainnet");
  assert.equal(body.kind, "mint");
  const p = await worker.fetch(
    new Request("https://rootsvm.com/api/audit?program=TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb&cluster=mainnet"),
    env
  );
  const pb = await p.json();
  assert.equal(p.status, 200, JSON.stringify(pb));
  assert.equal(pb.cluster, "mainnet");
  assert.notEqual(pb.verified_build.status, "not_applicable");
});
