// Generates site/sitemap.xml from the program registry and token mint list.
// Usage: node scripts/generate-sitemap.mjs
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const repo = fileURLToPath(new URL("../", import.meta.url));
const SITE = "https://rootsvm.com";

export function xmlEscape(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

const LASTMOD = "2026-12-28";

export function sitemapEntries(scorecard, mints) {
  const programs = [...new Set(scorecard.reports.flatMap((report) => report.programs.map((entry) => entry.program)))].sort();
  const mintAddresses = [...new Set(mints.mints.map((entry) => entry.address))].sort();
  return [
    { loc: SITE + "/", lastmod: LASTMOD },
    ...programs.map((address) => ({ loc: SITE + "/program/" + address, lastmod: LASTMOD })),
    ...mintAddresses.map((address) => ({ loc: SITE + "/mint/" + address, lastmod: LASTMOD })),
  ];
}

export function renderSitemap(entries) {
  const lines = ['<?xml version="1.0" encoding="UTF-8"?>', '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'];
  for (const entry of entries) {
    lines.push("  <url>", "    <loc>" + xmlEscape(entry.loc) + "</loc>");
    if (entry.lastmod) lines.push("    <lastmod>" + entry.lastmod + "</lastmod>");
    lines.push("  </url>");
  }
  lines.push("</urlset>", "");
  return lines.join("\n");
}

export function generateSitemap(root = repo) {
  const scorecard = JSON.parse(fs.readFileSync(path.join(root, "site/data/scorecard.json"), "utf8"));
  const mints = JSON.parse(fs.readFileSync(path.join(root, "site/data/mints.json"), "utf8"));
  return renderSitemap(sitemapEntries(scorecard, mints));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  fs.writeFileSync(path.join(repo, "site/sitemap.xml"), generateSitemap());
}
