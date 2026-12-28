// Node tests for the rootsvm npm package in packages/rootsvm.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { isValidSolanaAddress, programUrl, mintUrl, auditAddress } from "../packages/rootsvm/index.js";
import { base58Decode } from "../site/sbpf.js";

const repo = fileURLToPath(new URL("../", import.meta.url));
const pkgDir = path.join(repo, "packages/rootsvm");
const readPkg = (name) => fs.readFileSync(path.join(pkgDir, name), "utf8");

const USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const SYSTEM_PROGRAM = "11111111111111111111111111111111";

test("isValidSolanaAddress accepts real program, mint, and system addresses", () => {
  for (const addr of [USDC, TOKEN_PROGRAM, SYSTEM_PROGRAM, "So11111111111111111111111111111111111111112"]) {
    assert.equal(isValidSolanaAddress(addr), true, addr);
    assert.equal(base58Decode(addr).length, 32, addr);
  }
});

test("isValidSolanaAddress rejects malformed, wrong-length, and non-string input", () => {
  for (const addr of [
    "",
    "not-a-valid-address",
    USDC.slice(0, 31),
    USDC + "1".repeat(13),
    "0" + USDC.slice(1),
    "O" + USDC.slice(1),
    "I" + USDC.slice(1),
    "l" + USDC.slice(1),
    " " + USDC,
    USDC + " ",
    "1".repeat(31),
    "1".repeat(33),
    "z".repeat(44),
    null,
    undefined,
    42,
    {},
    [USDC],
  ]) {
    assert.equal(isValidSolanaAddress(addr), false, String(addr));
  }
});

test("isValidSolanaAddress agrees with the site Base58 decoder on 32-byte length", () => {
  const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  let seed = 7;
  const next = () => (seed = (seed * 1103515245 + 12345) % 2147483648);
  for (let i = 0; i < 400; i++) {
    const len = 30 + (next() % 17);
    let s = "";
    for (let j = 0; j < len; j++) s += alphabet[next() % alphabet.length];
    if (i % 5 === 0) s = "1".repeat(1 + (next() % 3)) + s.slice(3);
    let decoded = -1;
    try {
      decoded = base58Decode(s).length;
    } catch {}
    const expected = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(s) && decoded === 32;
    assert.equal(isValidSolanaAddress(s), expected, s);
  }
});

test("programUrl and mintUrl build rootsvm.com report URLs and honor a custom base URL", () => {
  assert.equal(programUrl(TOKEN_PROGRAM), `https://rootsvm.com/program/${TOKEN_PROGRAM}`);
  assert.equal(mintUrl(USDC), `https://rootsvm.com/mint/${USDC}`);
  assert.equal(programUrl(TOKEN_PROGRAM, "https://example.test/"), `https://example.test/program/${TOKEN_PROGRAM}`);
  assert.equal(mintUrl(USDC, "http://localhost:8787///"), `http://localhost:8787/mint/${USDC}`);
});

test("programUrl and mintUrl reject invalid addresses and invalid base URLs", () => {
  assert.throws(() => programUrl("not-a-valid-address"), TypeError);
  assert.throws(() => mintUrl(""), TypeError);
  assert.throws(() => mintUrl(null), TypeError);
  assert.throws(() => programUrl(TOKEN_PROGRAM, ""), TypeError);
  assert.throws(() => programUrl(TOKEN_PROGRAM, "not a url"), TypeError);
  assert.throws(() => programUrl(TOKEN_PROGRAM, "javascript:alert(1)"), TypeError);
});

test("auditAddress validates the address before calling fetch", async () => {
  let calls = 0;
  const fetchImpl = async () => {
    calls++;
    return { ok: true, status: 200, json: async () => ({}) };
  };
  await assert.rejects(auditAddress("not-a-valid-address", { fetchImpl }), TypeError);
  await assert.rejects(auditAddress(undefined, { fetchImpl }), TypeError);
  assert.equal(calls, 0);
});

test("auditAddress requests /api/audit with the address and returns parsed JSON", async () => {
  const seen = [];
  const report = { address: USDC, kind: "mint" };
  const fetchImpl = async (url, init) => {
    seen.push({ url, init });
    return { ok: true, status: 200, json: async () => report };
  };
  assert.equal(await auditAddress(USDC, { fetchImpl }), report);
  assert.equal(await auditAddress(TOKEN_PROGRAM, { baseUrl: "https://example.test/", fetchImpl }), report);
  assert.deepEqual(seen.map((s) => s.url), [
    `https://rootsvm.com/api/audit?address=${USDC}`,
    `https://example.test/api/audit?address=${TOKEN_PROGRAM}`,
  ]);
  assert.equal(seen[0].init.headers.accept, "application/json");
});

test("auditAddress uses globalThis.fetch by default and reports HTTP errors", async () => {
  const original = globalThis.fetch;
  try {
    globalThis.fetch = async (url) => ({ ok: true, status: 200, json: async () => ({ url }) });
    assert.deepEqual(await auditAddress(USDC), { url: `https://rootsvm.com/api/audit?address=${USDC}` });
  } finally {
    globalThis.fetch = original;
  }
  const failing = async () => ({ ok: false, status: 429, json: async () => ({}) });
  await assert.rejects(auditAddress(USDC, { fetchImpl: failing }), /HTTP 429/);
  await assert.rejects(auditAddress(USDC, { fetchImpl: "nope" }), TypeError);
});

test("packages/rootsvm package.json declares the rootsvm 0.1.0 ESM package metadata", () => {
  const pkg = JSON.parse(readPkg("package.json"));
  assert.equal(pkg.name, "rootsvm");
  assert.equal(pkg.version, "0.1.0");
  assert.equal(pkg.description, "Solana program and token mint verification helpers and RootSVM API client");
  assert.equal(pkg.type, "module");
  assert.equal(pkg.main, "./index.js");
  assert.deepEqual(pkg.exports, { ".": "./index.js" });
  assert.equal(pkg.types, "./index.d.ts");
  assert.deepEqual(pkg.files, ["index.js", "index.d.ts", "README.md", "LICENSE"]);
  assert.equal(pkg.license, "MIT");
  assert.equal(pkg.author, "JG21OX <hello@countyroot.com>");
  assert.equal(pkg.homepage, "https://rootsvm.com");
  assert.deepEqual(pkg.repository, {
    type: "git",
    url: "https://github.com/JG21OX/rootsvm.git",
    directory: "packages/rootsvm",
  });
  assert.deepEqual(pkg.keywords, ["solana", "svm", "rootsvm", "sbpf", "token-2022", "post-quantum", "security", "audit"]);
  assert.deepEqual(pkg.engines, { node: ">=18" });
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.private, undefined);
  for (const file of pkg.files) assert.ok(fs.existsSync(path.join(pkgDir, file)), file);
  assert.equal(readPkg("LICENSE"), fs.readFileSync(path.join(repo, "LICENSE"), "utf8"));
  assert.match(readPkg("LICENSE"), /Copyright \(c\) 2026 RootSVM/);
});

test("packages/rootsvm ships declarations for every export and no runtime dependencies", () => {
  const dts = readPkg("index.d.ts");
  for (const name of ["isValidSolanaAddress", "programUrl", "mintUrl", "auditAddress", "AuditAddressOptions"]) {
    assert.match(dts, new RegExp(`export (function|interface) ${name}\\b`), name);
  }
  const js = readPkg("index.js");
  assert.doesNotMatch(js, /^import\s/m);
  assert.doesNotMatch(js, /require\(/);
});
