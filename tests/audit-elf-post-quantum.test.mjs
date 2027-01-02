// Node tests for the nested elf.post_quantum block in /api/audit program responses.
// Run: node --test tests/

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import worker from "../worker/index.js";

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58Decode(s) {
  let n = 0n;
  for (const c of s) n = n * 58n + BigInt(B58.indexOf(c));
  const out = [];
  while (n > 0n) {
    out.unshift(Number(n & 0xffn));
    n >>= 8n;
  }
  for (const c of s) {
    if (c !== "1") break;
    out.unshift(0);
  }
  return Uint8Array.from(out);
}

const PROGRAM = "9XLf4jK2gBKZSPxvNdUwQedU4WRvfJSBkPNnGwnX1XUV";
const PROGRAMDATA = "5FmYg2UZ95taQHySUHkN3Z1Wc2TEzWcVk5v5WmNcfbCA";
const AUTHORITY = "Ci6mwUMoo6APAziVyZQWhcsbN2SCC7HREemjPfEig2dX";
const LOADER = "BPFLoaderUpgradeab1e11111111111111111111111";
const elf = new Uint8Array(readFileSync(new URL("../site/assets/vault_v1.so", import.meta.url)));

function programAccount() {
  const data = new Uint8Array(36);
  new DataView(data.buffer).setUint32(0, 2, true);
  data.set(base58Decode(PROGRAMDATA), 4);
  return { owner: LOADER, executable: true, lamports: 1, data: [Buffer.from(data).toString("base64"), "base64"] };
}

function programDataAccount(authority) {
  const data = new Uint8Array(45 + elf.length);
  const view = new DataView(data.buffer);
  view.setUint32(0, 3, true);
  view.setBigUint64(4, 100n, true);
  if (authority) {
    data[12] = 1;
    data.set(base58Decode(authority), 13);
  }
  data.set(elf, 45);
  return { owner: LOADER, executable: false, lamports: 1, data: [Buffer.from(data).toString("base64"), "base64"] };
}

async function audit(authority, cluster) {
  const original = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    if (!init || !init.body) return new Response("{}", { status: 500 });
    const req = JSON.parse(init.body);
    if (req.method !== "getAccountInfo") return new Response("{}", { status: 500 });
    const key = req.params[0];
    const value = key === PROGRAM ? programAccount() : key === PROGRAMDATA ? programDataAccount(authority) : null;
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { context: { slot: 1 }, value } }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  };
  try {
    const r = await worker.fetch(
      new Request("https://rootsvm.com/api/audit?program=" + PROGRAM + "&cluster=" + cluster),
      { ASSETS: { fetch: async () => new Response("asset") } }
    );
    const body = await r.json();
    assert.equal(r.status, 200, JSON.stringify(body));
    return body;
  } finally {
    globalThis.fetch = original;
  }
}

test("elf.post_quantum matches the top-level post_quantum for an upgradeable program", async () => {
  for (const cluster of ["devnet", "mainnet"]) {
    const body = await audit(AUTHORITY, cluster);
    assert.equal(body.upgrade_authority.status, "upgradeable");
    assert.equal(body.post_quantum.status, "upgrade_authority_exposed");
    assert.equal(body.post_quantum.upgrade_authority_posture, "ed25519_upgradeable");
    assert.deepEqual(body.elf.post_quantum, body.post_quantum);
  }
});

test("elf.post_quantum matches the top-level post_quantum for an immutable program", async () => {
  const body = await audit(null, "mainnet");
  assert.equal(body.upgrade_authority.status, "immutable");
  assert.equal(body.post_quantum.upgrade_authority_posture, "immutable");
  assert.deepEqual(body.elf.post_quantum, body.post_quantum);
});
