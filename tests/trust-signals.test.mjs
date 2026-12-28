// Node tests for the security.txt file, security policy, license, and binary checksums.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";

import worker from "../worker/index.js";

const repo = fileURLToPath(new URL("../", import.meta.url));
const read = (name) => fs.readFileSync(path.join(repo, name), "utf8");

const SECURITY_TXT_FIELDS = {
  Contact: [
    "https://github.com/JG21OX/rootsvm/security/advisories/new",
    "mailto:hello@countyroot.com",
  ],
  Expires: ["2027-12-28T06:00:00.000Z"],
  "Preferred-Languages": ["en"],
  Canonical: ["https://rootsvm.com/.well-known/security.txt"],
  Policy: ["https://github.com/JG21OX/rootsvm/blob/main/SECURITY.md"],
};

function assetEnv() {
  const seen = [];
  const env = {
    ASSETS: {
      fetch: async (request) => {
        const pathname = new URL(request.url).pathname;
        seen.push(pathname);
        const file = path.join(repo, "site", pathname);
        if (!fs.existsSync(file) || !fs.statSync(file).isFile()) {
          return new Response("not found", { status: 404, headers: { "Content-Type": "text/plain" } });
        }
        const type = pathname.endsWith(".txt") ? "text/plain; charset=utf-8" : "application/octet-stream";
        return new Response(fs.readFileSync(file), { status: 200, headers: { "Content-Type": type } });
      },
    },
  };
  return { env, seen };
}

test("security.txt follows RFC 9116 and lists the published contacts", () => {
  const text = read("site/.well-known/security.txt");
  assert.doesNotMatch(text, /[^\r]\n/, "lines are separated by CRLF");
  const fields = {};
  for (const line of text.split("\r\n").filter(Boolean)) {
    const match = line.match(/^([A-Za-z-]+):\s*(.+)$/);
    assert.ok(match, line);
    (fields[match[1]] ??= []).push(match[2]);
  }
  assert.deepEqual(fields, SECURITY_TXT_FIELDS);
  const expires = Date.parse(fields.Expires[0]);
  assert.ok(expires > Date.now(), "Expires is in the future");
  assert.ok(expires - Date.now() < 366 * 24 * 60 * 60 * 1000, "Expires is less than a year ahead");
});

test("Worker serves /.well-known/security.txt from static assets as text/plain", async () => {
  const { env, seen } = assetEnv();
  const response = await worker.fetch(new Request("https://rootsvm.com/.well-known/security.txt"), env);
  assert.equal(response.status, 200);
  assert.match(response.headers.get("Content-Type"), /^text\/plain/);
  assert.equal(await response.text(), read("site/.well-known/security.txt"));
  assert.deepEqual(seen, ["/.well-known/security.txt"]);
  assert.equal(response.headers.get("X-Frame-Options"), "DENY");
  assert.equal(response.headers.get("X-Content-Type-Options"), "nosniff");
  assert.ok(response.headers.get("Content-Security-Policy"));
  assert.equal(response.headers.get("Strict-Transport-Security"), "max-age=31536000; includeSubDomains");
});

test("LICENSE is the standard MIT License without an appended notice", () => {
  const license = read("LICENSE");
  assert.match(license, /^MIT License\n\nCopyright \(c\) 2026 RootSVM\n/);
  assert.doesNotMatch(license, /Brand|Logo|trademark|reserved/i);
  assert.match(license, /THE SOFTWARE IS PROVIDED "AS IS"/);
  const trademarks = read("TRADEMARKS.md");
  for (const name of ["site/assets/favicon-16.png", "site/assets/favicon-32.png", "site/assets/og-card.png"]) {
    assert.ok(trademarks.includes(name), name);
  }
  const readme = read("README.md");
  for (const link of ["(LICENSE)", "(TRADEMARKS.md)", "(SECURITY.md)", "(CHECKSUMS.sha256)"]) {
    assert.ok(readme.includes(link), link);
  }
});

test("SECURITY.md describes private reporting and binary verification", () => {
  const policy = read("SECURITY.md");
  assert.ok(policy.includes("https://github.com/JG21OX/rootsvm/security/advisories/new"));
  assert.ok(policy.includes("hello@countyroot.com"));
  assert.match(policy, /72 hours/);
  assert.ok(policy.includes("sha256sum -c CHECKSUMS.sha256"));
  for (const crate of ["rootsvm-audit", "rootsvm-lang", "rootsvm-wasm", "rootsvm-cli"]) {
    assert.ok(policy.includes(crate), crate);
  }
});

test("CHECKSUMS.sha256 matches every committed binary asset", () => {
  const output = execFileSync("sha256sum", ["-c", "CHECKSUMS.sha256"], { cwd: repo, encoding: "utf8" });
  const lines = output.trim().split("\n");
  assert.ok(lines.length > 0);
  for (const line of lines) assert.match(line, /: OK$/);
  const listed = read("CHECKSUMS.sha256").trim().split("\n").map((line) => line.slice(66));
  assert.deepEqual(listed, [...listed].sort());
  for (const name of ["site/assets/rootsvm_wasm.wasm", "site/assets/vault_v1.so", "site/assets/og-card.png", "site/assets/rootsvm-icon-192.png"]) {
    assert.ok(listed.includes(name), name);
  }
});
