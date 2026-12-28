// Node tests for dynamic SEO metadata on /program/<address> and /mint/<address>, and the expanded sitemap.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import worker, { isValidRouteAddress } from "../worker/index.js";
import { generateSitemap } from "../scripts/generate-sitemap.mjs";

const repo = fileURLToPath(new URL("../", import.meta.url));
const read = (name) => fs.readFileSync(path.join(repo, name), "utf8");
const scorecard = JSON.parse(read("site/data/scorecard.json"));
const mints = JSON.parse(read("site/data/mints.json"));
const programs = scorecard.reports.flatMap((report) => report.programs);

const TYPES = {
  ".html": "text/html",
  ".json": "application/json",
  ".xml": "application/xml",
  ".txt": "text/plain",
};

function assetsEnv(options = {}) {
  const calls = [];
  const env = {
    ASSETS: {
      fetch: async (request) => {
        const pathname = new URL(request.url).pathname;
        calls.push({ pathname, method: request.method });
        if (options.failData && pathname.startsWith("/data/")) {
          return new Response("unavailable", { status: 503 });
        }
        const file = path.join(repo, "site", pathname === "/" ? "index.html" : pathname);
        if (!fs.existsSync(file) || !fs.statSync(file).isFile()) {
          return new Response("not found", { status: 404, headers: { "Content-Type": "text/plain" } });
        }
        return new Response(fs.readFileSync(file), {
          status: 200,
          headers: { "Content-Type": TYPES[path.extname(file)] || "application/octet-stream", ETag: '"asset-etag"' },
        });
      },
    },
  };
  return { env, calls };
}

function attributes(tag) {
  return Object.fromEntries([...tag.matchAll(/([\w:-]+)="([^"]*)"/g)].map((m) => [m[1], m[2]]));
}

function metaContent(html, key) {
  const matches = [...html.matchAll(/<meta\s[^>]*>/g)]
    .map((m) => attributes(m[0]))
    .filter((a) => a.name === key || a.property === key);
  assert.equal(matches.length, 1, key);
  return matches[0].content;
}

function pageSeo(html) {
  const title = html.match(/<title>([\s\S]*?)<\/title>/);
  assert.ok(title, "title");
  const canonical = [...html.matchAll(/<link\s[^>]*rel="canonical"[^>]*>/g)];
  assert.equal(canonical.length, 1, "canonical");
  const robots = [...html.matchAll(/<meta\s[^>]*name="robots"[^>]*>/g)].map((m) => attributes(m[0]).content);
  return {
    title: title[1],
    description: metaContent(html, "description"),
    canonical: attributes(canonical[0][0]).href,
    ogUrl: metaContent(html, "og:url"),
    ogTitle: metaContent(html, "og:title"),
    ogDescription: metaContent(html, "og:description"),
    twitterTitle: metaContent(html, "twitter:title"),
    twitterDescription: metaContent(html, "twitter:description"),
    robots,
  };
}

function assertSecurityHeaders(response) {
  assert.match(response.headers.get("Content-Security-Policy") || "", /default-src 'self'/);
  assert.match(response.headers.get("Content-Security-Policy") || "", /frame-ancestors 'none'/);
  assert.equal(response.headers.get("Strict-Transport-Security"), "max-age=31536000; includeSubDomains");
  assert.equal(response.headers.get("X-Frame-Options"), "DENY");
  assert.equal(response.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(response.headers.get("Referrer-Policy"), "strict-origin-when-cross-origin");
  assert.match(response.headers.get("Permissions-Policy") || "", /camera=\(\)/);
}

function assertRouteSeo(seo, canonical, title, description) {
  assert.equal(seo.title, title);
  assert.equal(seo.description, description);
  assert.equal(seo.canonical, canonical);
  assert.equal(seo.ogUrl, canonical);
  assert.equal(seo.ogTitle, title);
  assert.equal(seo.ogDescription, description);
  assert.equal(seo.twitterTitle, title);
  assert.equal(seo.twitterDescription, description);
  assert.deepEqual(seo.robots, []);
}

function short(address) {
  return address.slice(0, 4) + "…" + address.slice(-4);
}

function escapeHtml(value) {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

const SPL_TOKEN = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const SOL = "So11111111111111111111111111111111111111112";
const USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const UNKNOWN = "Vote111111111111111111111111111111111111111";

test("route address validation requires 32 to 44 Base58 characters decoding to 32 bytes", () => {
  for (const address of [SPL_TOKEN, SOL, USDC, UNKNOWN, "11111111111111111111111111111111"]) {
    assert.equal(isValidRouteAddress(address), true, address);
  }
  for (const address of ["", "not-valid", "0OIl" + SPL_TOKEN.slice(4), "1".repeat(31), "z".repeat(44), "z".repeat(45), "<script>", null]) {
    assert.equal(isValidRouteAddress(address), false, String(address));
  }
  assert.equal(isValidRouteAddress(UNKNOWN), true);
  assert.ok(!programs.some((p) => p.program === UNKNOWN) && !mints.mints.some((m) => m.address === UNKNOWN));
});

test("known program routes return registry metadata, exact canonical URL, and security headers", async () => {
  const { env } = assetsEnv();
  const known = programs.filter((p) => [SPL_TOKEN, "LockrWmn6K5twhz3y9w1dQERbmgSaRkfnTeTKbpofwE", programs[0].program].includes(p.program));
  assert.equal(known.length, 3);
  assert.ok(known.some((p) => p.name.includes("&")), "includes a name with an ampersand");
  for (const entry of known) {
    for (const suffix of ["", "/", "?cluster=devnet"]) {
      const response = await worker.fetch(new Request("https://rootsvm.com/program/" + entry.program + suffix), env);
      assert.equal(response.status, 200, entry.program);
      assert.match(response.headers.get("Content-Type") || "", /^text\/html/);
      assert.equal(response.headers.get("ETag"), null);
      assertSecurityHeaders(response);
      const name = escapeHtml(entry.name);
      assertRouteSeo(
        pageSeo(await response.text()),
        "https://rootsvm.com/program/" + entry.program,
        name + " (" + short(entry.program) + ") — Solana Program Audit | RootSVM",
        "Live on-chain audit of " + name + " (" + entry.program + ") on Solana: upgrade authority, loader, post-quantum readiness, and verification status on RootSVM."
      );
    }
  }
});

test("every registry program and listed mint gets its own title and canonical URL", async () => {
  const { env } = assetsEnv();
  for (const entry of programs) {
    const html = await (await worker.fetch(new Request("https://rootsvm.com/program/" + entry.program), env)).text();
    const seo = pageSeo(html);
    assert.equal(seo.canonical, "https://rootsvm.com/program/" + entry.program);
    assert.equal(seo.title, escapeHtml(entry.name) + " (" + short(entry.program) + ") — Solana Program Audit | RootSVM");
  }
  for (const entry of mints.mints) {
    const html = await (await worker.fetch(new Request("https://rootsvm.com/mint/" + entry.address), env)).text();
    assert.equal(pageSeo(html).canonical, "https://rootsvm.com/mint/" + entry.address);
  }
});

test("known mint routes for SOL and USDC return token metadata and exact canonical URL", async () => {
  const { env } = assetsEnv();
  for (const address of [SOL, USDC]) {
    const entry = mints.mints.find((m) => m.address === address);
    assert.ok(entry, address);
    const response = await worker.fetch(new Request("https://rootsvm.com/mint/" + address), env);
    assert.equal(response.status, 200);
    assertSecurityHeaders(response);
    assertRouteSeo(
      pageSeo(await response.text()),
      "https://rootsvm.com/mint/" + address,
      entry.name + " (" + entry.symbol + ") — Solana Token Mint Audit | RootSVM",
      "Live on-chain Solana token mint audit for " + entry.name + " (" + entry.symbol + ", " + address + "): mint and freeze authority, supply, Token-2022 extensions, and PQ readiness on RootSVM."
    );
  }
  const sol = pageSeo(await (await worker.fetch(new Request("https://rootsvm.com/mint/" + SOL), env)).text());
  assert.equal(sol.title, "Solana (SOL) — Solana Token Mint Audit | RootSVM");
  const usdc = pageSeo(await (await worker.fetch(new Request("https://rootsvm.com/mint/" + USDC), env)).text());
  assert.equal(usdc.title, "USD Coin (USDC) — Solana Token Mint Audit | RootSVM");
});

test("unknown valid program and mint addresses return address-based metadata and exact canonical URL", async () => {
  const { env } = assetsEnv();
  const program = await worker.fetch(new Request("https://rootsvm.com/program/" + UNKNOWN), env);
  assert.equal(program.status, 200);
  assertSecurityHeaders(program);
  assertRouteSeo(
    pageSeo(await program.text()),
    "https://rootsvm.com/program/" + UNKNOWN,
    "Program " + UNKNOWN + " — Solana Program Audit | RootSVM",
    "Live on-chain Solana program audit for " + UNKNOWN + ": upgrade authority, loader, executable status, and post-quantum readiness on RootSVM."
  );

  const mint = await worker.fetch(new Request("https://rootsvm.com/mint/" + UNKNOWN + "/"), env);
  assert.equal(mint.status, 200);
  assertSecurityHeaders(mint);
  assertRouteSeo(
    pageSeo(await mint.text()),
    "https://rootsvm.com/mint/" + UNKNOWN,
    "Mint " + UNKNOWN + " — Solana Token Mint Audit | RootSVM",
    "Live on-chain Solana token mint audit for " + UNKNOWN + ": mint authority, freeze authority, supply, Token-2022 extensions, and PQ readiness on RootSVM."
  );

  // A listed mint address opened as a program, and a listed program opened as a mint, use address-based metadata.
  const crossMint = pageSeo(await (await worker.fetch(new Request("https://rootsvm.com/program/" + USDC), env)).text());
  assert.equal(crossMint.title, "Program " + USDC + " — Solana Program Audit | RootSVM");
  const crossProgram = pageSeo(await (await worker.fetch(new Request("https://rootsvm.com/mint/" + SPL_TOKEN), env)).text());
  assert.equal(crossProgram.title, "Mint " + SPL_TOKEN + " — Solana Token Mint Audit | RootSVM");
});

test("HEAD requests on deep links return rewritten headers without a body", async () => {
  const { env } = assetsEnv();
  const response = await worker.fetch(new Request("https://rootsvm.com/program/" + SPL_TOKEN, { method: "HEAD" }), env);
  assert.equal(response.status, 200);
  assert.equal(await response.text(), "");
  assertSecurityHeaders(response);
  const invalid = await worker.fetch(new Request("https://rootsvm.com/mint/not-valid", { method: "HEAD" }), env);
  assert.equal(invalid.status, 200);
  assert.equal(await invalid.text(), "");
  assert.equal(invalid.headers.get("X-Robots-Tag"), null);
});

test("registry data is loaded from static assets once per isolate", async () => {
  const { env, calls } = assetsEnv();
  for (let i = 0; i < 3; i++) {
    await worker.fetch(new Request("https://rootsvm.com/program/" + SPL_TOKEN), env);
    await worker.fetch(new Request("https://rootsvm.com/mint/" + USDC), env);
  }
  assert.ok(calls.filter((c) => c.pathname === "/data/scorecard.json").length <= 1);
  assert.ok(calls.filter((c) => c.pathname === "/data/mints.json").length <= 1);
});

test("deep links fall back to address-based metadata when registry data cannot be loaded", async () => {
  const fresh = await import("../worker/index.js?catalog-unavailable");
  const { env } = assetsEnv({ failData: true });
  const program = await fresh.default.fetch(new Request("https://rootsvm.com/program/" + SPL_TOKEN), env);
  assert.equal(program.status, 200);
  assertSecurityHeaders(program);
  assertRouteSeo(
    pageSeo(await program.text()),
    "https://rootsvm.com/program/" + SPL_TOKEN,
    "Program " + SPL_TOKEN + " — Solana Program Audit | RootSVM",
    "Live on-chain Solana program audit for " + SPL_TOKEN + ": upgrade authority, loader, executable status, and post-quantum readiness on RootSVM."
  );
  const mint = await fresh.default.fetch(new Request("https://rootsvm.com/mint/" + USDC), env);
  assert.equal(pageSeo(await mint.text()).title, "Mint " + USDC + " — Solana Token Mint Audit | RootSVM");
});

test("a failed registry load is retried on the next request", async () => {
  const fresh = await import("../worker/index.js?catalog-retry");
  let fail = true;
  const base = assetsEnv();
  const env = {
    ASSETS: {
      fetch: async (request) => {
        if (fail && new URL(request.url).pathname.startsWith("/data/")) return new Response("unavailable", { status: 503 });
        return base.env.ASSETS.fetch(request);
      },
    },
  };
  const first = pageSeo(await (await fresh.default.fetch(new Request("https://rootsvm.com/program/" + SPL_TOKEN), env)).text());
  assert.equal(first.title, "Program " + SPL_TOKEN + " — Solana Program Audit | RootSVM");
  fail = false;
  const second = pageSeo(await (await fresh.default.fetch(new Request("https://rootsvm.com/program/" + SPL_TOKEN), env)).text());
  assert.equal(second.title, "SPL Token (" + short(SPL_TOKEN) + ") — Solana Program Audit | RootSVM");
});

test("invalid program and mint paths serve index.html with noindex and no route canonical URL", async () => {
  const { env } = assetsEnv();
  const invalid = [
    "/program/not-valid",
    "/mint/not-valid",
    "/program/%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    "/mint/%22%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    "/program/" + "z".repeat(44),
    "/program/" + SPL_TOKEN + "/extra",
    "/mint/" + USDC + "/extra/segment",
    "/program/",
    "/program/" + "1".repeat(31),
  ];
  for (const pathname of invalid) {
    const response = await worker.fetch(new Request("https://rootsvm.com" + pathname), env);
    assert.equal(response.status, 200, pathname);
    assertSecurityHeaders(response);
    const html = await response.text();
    const seo = pageSeo(html);
    assert.deepEqual(seo.robots, ["noindex, nofollow"], pathname);
    assert.equal(seo.canonical, "https://rootsvm.com/", pathname);
    assert.equal(seo.ogUrl, "https://rootsvm.com/", pathname);
    assert.equal(seo.title, "RootSVM — Verify Solana programs and token mints", pathname);
    assert.ok(!html.includes("<script>alert(1)<\/script>"), pathname);
    assert.ok(!/canonical" href="https:\/\/rootsvm\.com\/(program|mint)\//.test(html), pathname);
  }
});

test("homepage and static assets keep their original metadata", async () => {
  const { env } = assetsEnv();
  const home = await worker.fetch(new Request("https://rootsvm.com/"), env);
  assert.equal(await home.text(), read("site/index.html"));
  const sitemap = await worker.fetch(new Request("https://rootsvm.com/sitemap.xml"), env);
  assert.equal(await sitemap.text(), read("site/sitemap.xml"));
  const missing = await worker.fetch(new Request("https://rootsvm.com/does-not-exist.js"), env);
  assert.equal(missing.status, 404);
  for (const pathname of ["/mint", "/program"]) {
    const bare = await worker.fetch(new Request("https://rootsvm.com" + pathname), env);
    assert.equal(bare.status, 404, pathname);
  }
  const posted = await worker.fetch(new Request("https://rootsvm.com/program/" + SPL_TOKEN, { method: "POST" }), env);
  assert.equal(posted.status, 200);
  assert.equal(await posted.text(), read("site/index.html"));
});

function sitemapLocs(xml) {
  return [...xml.matchAll(/<loc>([^<]*)<\/loc>/g)].map((m) => m[1]);
}

test("sitemap.xml is well-formed and lists the homepage, every registry program, and every listed mint", () => {
  const xml = read("site/sitemap.xml");
  assert.match(xml, /^<\?xml version="1\.0" encoding="UTF-8"\?>\n<urlset xmlns="http:\/\/www\.sitemaps\.org\/schemas\/sitemap\/0\.9">\n/);
  assert.match(xml, /<\/urlset>\n$/);
  const blocks = [...xml.matchAll(/  <url>\n    <loc>([^<\s]+)<\/loc>\n    <lastmod>(\d{4}-\d{2}-\d{2})<\/lastmod>\n  <\/url>\n/g)];
  const locs = sitemapLocs(xml);
  assert.equal(blocks.length, locs.length, "every url entry has the expected structure");
  assert.ok(blocks.every((b) => b[2] === "2026-12-28"));
  const stripped = xml
    .replace(/^<\?xml version="1\.0" encoding="UTF-8"\?>\n/, "")
    .replace(/<\/?urlset[^>]*>\n/g, "")
    .replace(/  <url>\n    <loc>[^<]*<\/loc>\n    <lastmod>[^<]*<\/lastmod>\n  <\/url>\n/g, "");
  assert.equal(stripped, "", "no unexpected markup");
  for (const loc of locs) {
    assert.match(loc, /^https:\/\/rootsvm\.com\/(?:|program\/[1-9A-HJ-NP-Za-km-z]{32,44}|mint\/[1-9A-HJ-NP-Za-km-z]{32,44})$/);
    assert.ok(!/[&<>"']/.test(loc.replace(/&amp;/g, "")), loc);
  }

  const programIds = [...new Set(programs.map((p) => p.program))];
  const mintIds = [...new Set(mints.mints.map((m) => m.address))];
  assert.equal(programIds.length, 352);
  assert.equal(locs.length, 1 + programIds.length + mintIds.length);
  assert.equal(new Set(locs).size, locs.length, "no duplicates");
  assert.equal(locs[0], "https://rootsvm.com/");
  assert.deepEqual(
    locs.filter((l) => l.includes("/program/")),
    [...programIds].sort().map((id) => "https://rootsvm.com/program/" + id)
  );
  assert.deepEqual(
    locs.filter((l) => l.includes("/mint/")),
    [...mintIds].sort().map((id) => "https://rootsvm.com/mint/" + id)
  );
  for (const id of [...programIds, ...mintIds]) assert.equal(isValidRouteAddress(id), true, id);
  assert.equal(xml, generateSitemap(repo), "sitemap.xml matches scripts/generate-sitemap.mjs output");
});

test("sitemap program and mint pages are served with matching canonical URLs", async () => {
  const { env } = assetsEnv();
  const locs = sitemapLocs(read("site/sitemap.xml")).slice(1);
  for (const loc of [locs[0], locs[351], locs[352], locs[353]]) {
    const response = await worker.fetch(new Request(loc), env);
    assert.equal(response.status, 200, loc);
    assert.equal(pageSeo(await response.text()).canonical, loc);
  }
});
