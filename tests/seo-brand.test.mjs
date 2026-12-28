// Node tests for sitemap, web app manifest, social metadata, and brand links.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";

import worker from "../worker/index.js";

const repo = fileURLToPath(new URL("../", import.meta.url));
const read = (name) => fs.readFileSync(path.join(repo, name), "utf8");
const html = read("site/index.html");

function attributes(tag) {
  return Object.fromEntries([...tag.matchAll(/([\w:-]+)="([^"]*)"/g)].map((m) => [m[1], m[2]]));
}

function meta(key) {
  const matches = [...html.matchAll(/<meta\s[^>]*>/g)]
    .map((m) => attributes(m[0]))
    .filter((a) => a.name === key || a.property === key);
  assert.equal(matches.length, 1, key);
  return matches[0].content;
}

function pngSize(name) {
  const data = fs.readFileSync(path.join(repo, "site", name));
  assert.deepEqual([...data.subarray(0, 8)], [137, 80, 78, 71, 13, 10, 26, 10], name);
  assert.equal(data.toString("ascii", 12, 16), "IHDR", name);
  return [data.readUInt32BE(16), data.readUInt32BE(20)];
}

test("sitemap lists the canonical homepage, program, and mint pages, and robots.txt references it", () => {
  const sitemap = read("site/sitemap.xml");
  assert.match(sitemap, /^<\?xml version="1.0" encoding="UTF-8"\?>/);
  assert.match(sitemap, /<urlset xmlns="http:\/\/www.sitemaps.org\/schemas\/sitemap\/0.9">/);
  const locs = [...sitemap.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
  assert.equal(locs[0], "https://rootsvm.com/");
  assert.ok(locs.includes("https://rootsvm.com/program/TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"));
  assert.ok(locs.includes("https://rootsvm.com/mint/EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"));
  assert.match(sitemap, /<lastmod>2026-12-28<\/lastmod>/);
  const robots = read("site/robots.txt");
  assert.match(robots, /^User-agent: \*$/m);
  assert.match(robots, /^Allow: \/$/m);
  assert.match(robots, /^Sitemap: https:\/\/rootsvm.com\/sitemap.xml$/m);
});

test("web app manifest matches the site theme and references existing icons", () => {
  const manifest = JSON.parse(read("site/manifest.json"));
  assert.equal(manifest.name, "RootSVM");
  assert.equal(manifest.short_name, "RootSVM");
  assert.equal(manifest.start_url, "/");
  assert.equal(manifest.display, "standalone");
  const bg = read("site/styles.css").match(/--bg:\s*(#[0-9A-Fa-f]{6});/)[1];
  assert.equal(manifest.background_color, bg);
  assert.equal(manifest.theme_color, bg);
  assert.equal(meta("theme-color"), bg);
  assert.ok(html.includes('<link rel="manifest" href="/manifest.json">'));
  assert.deepEqual(manifest.icons.map((i) => i.sizes), ["192x192", "512x512"]);
  for (const icon of manifest.icons) {
    assert.equal(icon.type, "image/png");
    assert.deepEqual(pngSize(icon.src.slice(1)), icon.sizes.split("x").map(Number));
  }
});

test("social metadata uses the 1200x630 RootSVM card", () => {
  assert.deepEqual(pngSize("assets/og-card.png"), [1200, 630]);
  assert.equal(meta("og:image"), "https://rootsvm.com/assets/og-card.png");
  assert.equal(meta("og:image:width"), "1200");
  assert.equal(meta("og:image:height"), "630");
  assert.ok(meta("og:image:alt").includes("RootSVM"));
  assert.equal(meta("twitter:card"), "summary_large_image");
  assert.equal(meta("twitter:site"), "@RootSVMSol");
  assert.equal(meta("twitter:image"), "https://rootsvm.com/assets/og-card.png");
  assert.equal(meta("twitter:image:alt"), meta("og:image:alt"));
});

test("footer links to @RootSVMSol and preserves the copyright notice", () => {
  const footer = html.match(/<footer\b[\s\S]*?<\/footer>/)[0];
  const links = [...footer.matchAll(/<a\s[^>]*>/g)].map((m) => attributes(m[0]));
  const x = links.find((a) => a.href === "https://x.com/RootSVMSol");
  assert.ok(x);
  assert.equal(x.target, "_blank");
  assert.equal(x.rel, "noopener noreferrer");
  assert.match(footer, />@RootSVMSol<\/a>/);
  assert.ok(links.some((a) => a.href === "https://github.com/JG21OX/rootsvm"));
  const copyright = footer.split("\n").find((line) => line.includes('class="footer-copyright"'));
  assert.equal(
    copyright.replace(/<[^>]+>/g, "").trim(),
    "© 2026 RootSVM · Open-source software (MIT) · RootSVM name and logo all rights reserved"
  );
});

test("Worker serves SEO and brand assets", async () => {
  const env = {
    ASSETS: {
      fetch: async (request) => {
        const file = path.join(repo, "site", new URL(request.url).pathname);
        return fs.existsSync(file) && fs.statSync(file).isFile()
          ? new Response(fs.readFileSync(file))
          : new Response("not found", { status: 404 });
      },
    },
  };
  for (const name of ["/sitemap.xml", "/robots.txt", "/manifest.json", "/assets/og-card.png", "/assets/rootsvm-icon-192.png", "/assets/rootsvm-icon-512.png"]) {
    const response = await worker.fetch(new Request("https://rootsvm.com" + name), env);
    assert.equal(response.status, 200, name);
    assert.deepEqual(Buffer.from(await response.arrayBuffer()), fs.readFileSync(path.join(repo, "site", name)), name);
  }
});

test("WASM build remaps local paths and brand assets are reserved", () => {
  const script = path.join(repo, "scripts/build-wasm.sh");
  execFileSync("bash", ["-n", script]);
  const source = fs.readFileSync(script, "utf8");
  assert.ok(source.includes('--remap-path-prefix=' + '$' + '{HOME}=/build'));
  assert.ok(source.includes('--remap-path-prefix=' + '$' + '{ROOT_DIR}=/src'));
  const notice = read("TRADEMARKS.md");
  for (const name of ["site/assets/favicon-16.png", "site/assets/favicon-32.png", "site/assets/og-card.png"]) {
    assert.ok(notice.includes(name), name);
    assert.ok(fs.existsSync(path.join(repo, name)), name);
  }
});
