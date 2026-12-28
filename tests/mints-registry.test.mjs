// Node tests for the expanded token mint registry, self-hosted mint icons, and the read-only snapshot refresh.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import worker, { isValidRouteAddress } from "../worker/index.js";

const repo = fileURLToPath(new URL("../", import.meta.url));
const read = (name) => fs.readFileSync(path.join(repo, name), "utf8");
const registry = JSON.parse(read("site/data/mints.json"));

const SOL = "So11111111111111111111111111111111111111112";
const USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const PYUSD = "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo";
const SPL_TOKEN = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const TOKEN_2022 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";

const REQUIRED = [
  SOL,
  USDC,
  "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
  PYUSD,
  "USDSwr9ApdHk5bvJKMjzff41FfuX8bSxdKcR81vTwcA",
  "J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn",
  "mSoLzYCxHdYgdzU16g5QSh3i5K3z3KZK7ytfqcJm7So",
  "cbbtcf3aa214zXHbiAZQwf4122FBYbraNdFqgw4iMij",
  "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN",
  "jtojtomepa8beP8AuQc6eXt5FriJwfFMwQx2v2f9mCL",
  "4k3Dyjzvzp8eMZWUXbBCjEvwSkkk59S5iCNLY3QrkX6R",
  "HZ1JovNiVvGrGNiiYvEozEVgZ58xaU3RKwX8eACQBCt3",
  "hntyVP6YFm1Hg25TN9WGLqM12b8TQmcknKrdu1oxWux",
  "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263",
];

function assetsEnv() {
  return {
    ASSETS: {
      fetch: async (request) => {
        const pathname = new URL(request.url).pathname;
        const file = path.join(repo, "site", pathname === "/" ? "index.html" : pathname);
        if (!fs.existsSync(file) || !fs.statSync(file).isFile()) return new Response("not found", { status: 404 });
        const type = pathname.endsWith(".json") ? "application/json" : pathname.endsWith(".svg") ? "image/svg+xml" : "text/html";
        return new Response(fs.readFileSync(file), { status: 200, headers: { "Content-Type": type } });
      },
    },
  };
}

function escapeHtml(value) {
  return String(value).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

test("mint registry lists SOL and USDC first, then the expanded mainnet set", () => {
  assert.equal(registry.schema, "rootsvm.mints.v1");
  assert.equal(registry.cluster, "solana-mainnet");
  assert.ok(registry.mints.length >= 10, "expected at least 10 mints");
  assert.equal(registry.mints[0].address, SOL);
  assert.equal(registry.mints[1].address, USDC);
  assert.equal(registry.mints[0].category, "Native");
  assert.equal(registry.mints[1].category, "Stablecoin · 1:1 USDC:USD");
  const addresses = registry.mints.map((m) => m.address);
  assert.equal(new Set(addresses).size, addresses.length, "duplicate mint addresses");
  for (const address of REQUIRED) assert.ok(addresses.includes(address), "missing mint " + address);
  assert.ok(registry.mints.some((m) => m.token_program_id === TOKEN_2022), "expected at least one Token-2022 mint");
  const pyusd = registry.mints.find((m) => m.address === PYUSD);
  assert.equal(pyusd.token_program, "Token-2022");
  assert.ok(pyusd.extension_count > 0 && pyusd.extensions.length === pyusd.extension_count);
});

test("every mint has a valid address, a self-hosted icon, and complete snapshot fields", () => {
  for (const mint of registry.mints) {
    assert.equal(isValidRouteAddress(mint.address), true, mint.address);
    for (const field of ["name", "symbol", "issuer", "category", "token_program", "supply_raw", "supply_ui"]) {
      assert.ok(typeof mint[field] === "string" && mint[field].trim(), mint.address + " missing " + field);
    }
    assert.ok(Number.isInteger(mint.decimals) && mint.decimals >= 0 && mint.decimals <= 18, mint.address + " decimals");
    assert.match(String(mint.supply_raw), /^\d+$/, mint.address + " supply_raw");
    assert.ok(Number.isInteger(mint.rpc_slot) && mint.rpc_slot > 0, mint.address + " rpc_slot");
    assert.ok(mint.token_program_id === SPL_TOKEN || mint.token_program_id === TOKEN_2022, mint.address + " token program");
    assert.equal(mint.token_program, mint.token_program_id === TOKEN_2022 ? "Token-2022" : "SPL Token");
    for (const field of ["mint_authority", "freeze_authority"]) {
      assert.ok(mint[field] === null || isValidRouteAddress(mint[field]), mint.address + " " + field);
    }
    assert.ok(Array.isArray(mint.extensions), mint.address + " extensions");
    assert.equal(mint.extension_count, mint.extensions.length, mint.address + " extension_count");
    if (mint.token_program_id === SPL_TOKEN) assert.equal(mint.extension_count, 0, mint.address);
    assert.ok(mint.post_quantum && typeof mint.post_quantum.status === "string", mint.address + " post_quantum");
    assert.ok(Array.isArray(mint.post_quantum.active_authorities), mint.address + " active_authorities");

    assert.ok(typeof mint.icon === "string" && mint.icon.startsWith("/assets/mints/") && mint.icon.endsWith(".svg"), mint.icon);
    assert.ok(!/^https?:/i.test(mint.icon), "icon must be self-hosted: " + mint.icon);
    const iconPath = path.join(repo, "site", mint.icon);
    assert.ok(fs.existsSync(iconPath), "missing icon " + mint.icon);
    const svg = fs.readFileSync(iconPath, "utf8");
    assert.match(svg, /<svg\b[^>]*viewBox="0 0 64 64"/, mint.icon);
    assert.doesNotMatch(svg, /(?:href|src)\s*=\s*["']https?:/i, mint.icon + " references an external resource");
    assert.doesNotMatch(svg, /<script\b/i, mint.icon);
  }
  const icons = registry.mints.map((m) => m.icon);
  assert.equal(new Set(icons).size, icons.length, "each mint has its own icon");
});

test("native SOL snapshot keeps the native supply breakdown", () => {
  const sol = registry.mints.find((m) => m.address === SOL);
  assert.equal(sol.is_native_mint, true);
  assert.equal(sol.spl_mint_supply, "0");
  assert.ok(sol.native_supply && sol.native_supply.uncapped === true);
  assert.equal(sol.supply_raw, sol.native_supply.total_lamports);
  assert.equal(
    BigInt(sol.native_supply.circulating_lamports) + BigInt(sol.native_supply.non_circulating_lamports),
    BigInt(sol.native_supply.total_lamports)
  );
});

test("every registry mint renders its own /mint/<address> title, description, and canonical URL", async () => {
  const env = assetsEnv();
  for (const mint of registry.mints) {
    const url = "https://rootsvm.com/mint/" + mint.address;
    const response = await worker.fetch(new Request(url), env);
    assert.equal(response.status, 200, url);
    const html = await response.text();
    const title = html.match(/<title>([\s\S]*?)<\/title>/);
    assert.ok(title, url);
    assert.equal(title[1], escapeHtml(mint.name + " (" + mint.symbol + ")") + " — Solana Token Mint Audit | RootSVM", url);
    const canonical = html.match(/<link\s[^>]*rel="canonical"[^>]*href="([^"]+)"/);
    assert.ok(canonical, url);
    assert.equal(canonical[1], url);
    assert.match(html, new RegExp('<meta property="og:url" content="' + url + '"'));
    assert.doesNotMatch(html, /<meta\s[^>]*name="robots"[^>]*noindex/);
  }
});

test("sitemap includes every registry mint page", () => {
  const xml = read("site/sitemap.xml");
  for (const mint of registry.mints) {
    assert.ok(xml.includes("<loc>https://rootsvm.com/mint/" + mint.address + "</loc>"), mint.address);
  }
  assert.equal((xml.match(/<loc>https:\/\/rootsvm\.com\/mint\//g) || []).length, registry.mints.length);
});

test("weekly mint freshness workflow is read-only and never commits", () => {
  const workflow = read(".github/workflows/mints-freshness.yml");
  assert.match(workflow, /permissions:\n\s+contents: read/);
  assert.match(workflow, /cron: "0 14 \* \* 1"/);
  assert.match(workflow, /workflow_dispatch:/);
  assert.match(workflow, /node scripts\/refresh-mints\.mjs --check/);
  assert.doesNotMatch(workflow, /git (commit|push)|contents: write|peter-evans|create-pull-request/);
  const script = read("scripts/refresh-mints.mjs");
  assert.match(script, /--check/);
  assert.match(script, /SOLANA_RPC_URL/);
  assert.doesNotMatch(script, /git (commit|push)|child_process/);
});
