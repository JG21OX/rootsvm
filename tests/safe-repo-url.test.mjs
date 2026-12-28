// Node tests for HTTPS-only verified-build repository links.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

import { auditProgramLive, safeHttpsUrl } from "../worker/index.js";
import * as sbpf from "../site/sbpf.js";
import * as mintReport from "../site/mint-report.js";

const PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const VALID = [
  ["https://github.com/JG21OX/rootsvm", "https://github.com/JG21OX/rootsvm"],
  ["  https://github.com/solana-labs/solana-program-library  ", "https://github.com/solana-labs/solana-program-library"],
  ["HTTPS://GitHub.com/JG21OX/rootsvm", "https://github.com/JG21OX/rootsvm"],
  ["https://github.com", "https://github.com/"],
];
const INVALID = [
  "javascript:alert(1)",
  "JaVaScRiPt:alert(1)",
  " javascript:alert(1)",
  "http://example.com",
  "data:text/html,<script>alert(1)</script>",
  "data:text/html,...",
  "not a url",
  "https://",
  "https://[",
  "https:github.com/JG21OX/rootsvm",
  "/program/example",
  "//github.com/JG21OX/rootsvm",
  "",
  "   ",
  null,
  undefined,
  42,
  {},
];

function loadWorkbench() {
  const source = fs.readFileSync(new URL("../site/workbench.js", import.meta.url), "utf8");
  const init = /if \(document\.readyState === "loading"\) \{\s*document\.addEventListener\("DOMContentLoaded", initWorkbench\);\s*\} else \{\s*initWorkbench\(\);\s*\}\s*$/;
  assert.match(source, init);
  const body = source
    .replace(/^import\s*\{([\s\S]*?)\}\s*from\s*"\/([^"]+)";/gm, (_, names, file) => {
      return "const {" + names + "} = modules[" + JSON.stringify(file) + "];";
    })
    .replace(init, "");
  const context = vm.createContext({
    modules: { "sbpf.js": sbpf, "mint-report.js": mintReport },
    URL,
    TextEncoder,
    TextDecoder,
    window: { location: { origin: "https://rootsvm.com" } },
  });
  vm.runInContext(body + "\nglobalThis.workbench = { safeHttpsUrl, renderLiveAuditResult };", context);
  return context.workbench;
}

const workbench = loadWorkbench();

function render(verifiedBuild) {
  const box = { innerHTML: "", querySelector: () => null };
  workbench.renderLiveAuditResult(box, {
    kind: "program",
    cluster: "mainnet",
    program_id: PROGRAM,
    loader_kind: "bpf_loader_v2",
    verified_build: verifiedBuild,
  });
  const match = box.innerHTML.match(/<div class="s-label">OtterSec Verified Build<\/div><div class="s-val">([\s\S]*?)<\/div>/);
  assert.ok(match, "verified-build card is rendered");
  return match[1];
}

async function audit(repoUrl, record = { is_verified: false }) {
  const original = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const u = String(url);
    if (u.startsWith("https://verify.osec.io/")) {
      return new Response(JSON.stringify({ ...record, repo_url: repoUrl }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    const body = JSON.parse(init.body);
    if (body.method !== "getAccountInfo") throw new Error("Unexpected RPC method: " + body.method);
    return new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        result: {
          context: { slot: 1 },
          value: {
            owner: "BPFLoader2111111111111111111111111111111111",
            executable: true,
            lamports: 1,
            data: [Buffer.from([1, 2, 3]).toString("base64"), "base64"],
          },
        },
      }),
      { status: 200, headers: { "content-type": "application/json" } }
    );
  };
  try {
    const result = await auditProgramLive(PROGRAM, { SOLANA_RPC_URL: "https://rpc.example.com" });
    assert.equal(result.status, 200, JSON.stringify(result.body));
    return result.body.verified_build;
  } finally {
    globalThis.fetch = original;
  }
}

test("Worker and workbench URL helpers accept HTTPS and reject other values", () => {
  for (const helper of [safeHttpsUrl, workbench.safeHttpsUrl]) {
    for (const [input, expected] of VALID) assert.equal(helper(input), expected);
    for (const input of INVALID) assert.equal(helper(input), null, String(input));
  }
});

test("Worker returns normalized HTTPS repository URLs from OtterSec", async () => {
  for (const [input, expected] of VALID) {
    for (const record of [{ is_verified: false }, { is_verified: true }, { is_verified: true, executable_hash: "a".repeat(64) }]) {
      const vb = await audit(input, record);
      assert.equal(vb.repo_url, expected);
      assert.equal(vb.osec.repo_url, expected);
    }
  }
});

test("Worker drops non-HTTPS and malformed repository URLs from OtterSec", async () => {
  for (const input of INVALID) {
    for (const record of [{ is_verified: false }, { is_verified: true }, { is_verified: true, executable_hash: "a".repeat(64) }]) {
      const vb = await audit(input, record);
      assert.equal(vb.repo_url, null, String(input));
      assert.equal(vb.osec.repo_url, null, String(input));
    }
  }
});

test("Workbench renders HTTPS repository URLs as links", () => {
  for (const [input, expected] of VALID) {
    assert.equal(
      render({ status: "match", repo_url: input }),
      '<a href="' + expected + '" target="_blank" rel="noopener">Verified Source Repo ↗</a>'
    );
  }
  const html = render({ status: "match", repo_url: 'https://github.com/JG21OX/rootsvm?a=1&b="><img src=x onerror=alert(1)>' });
  assert.match(html, /^<a href="https:\/\/github\.com\//);
  assert.doesNotMatch(html, /<img/);
  assert.ok(html.includes("&amp;"));
});

test("Workbench does not link non-HTTPS or malformed repository URLs", () => {
  for (const input of INVALID) {
    const html = render({ status: "match", repo_url: input });
    assert.equal(html, '<span class="muted">No repo URL</span>', String(input));
    assert.doesNotMatch(html, /href=/);
  }
  assert.equal(render(null), '<span class="muted">No repo URL</span>');
  assert.equal(
    render({ status: "not_applicable", repo_url: "https://github.com/JG21OX/rootsvm" }),
    '<span class="muted">N/A (Mainnet only)</span>'
  );
});
