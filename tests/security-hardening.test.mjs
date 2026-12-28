// Node tests for rejecting URL credentials and oversized raw address strings.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

import worker, { auditProgramLive, safeHttpsUrl } from "../worker/index.js";
import * as sbpf from "../site/sbpf.js";
import * as mintReport from "../site/mint-report.js";

const PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const CREDENTIAL_URLS = [
  "https://user:pass@github.com/foo/bar",
  "https://user@github.com/foo/bar",
  "https://:pass@github.com/foo/bar",
  "  https://user:pass@github.com/foo/bar  ",
];
const PLAIN_URL = "https://github.com/foo/bar";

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
  vm.runInContext(body + "\nglobalThis.workbench = { safeHttpsUrl };", context);
  return context.workbench;
}

function loadAppSafeUrl() {
  const source = fs.readFileSync(new URL("../site/app.js", import.meta.url), "utf8");
  const match = source.match(/\n  function safeUrl\(u\) \{[\s\S]*?\n  \}\n/);
  assert.ok(match, "site/app.js defines safeUrl");
  const context = vm.createContext({ URL });
  vm.runInContext(match[0] + "\nglobalThis.safeUrl = safeUrl;", context);
  return context.safeUrl;
}

const workbench = loadWorkbench();
const appSafeUrl = loadAppSafeUrl();

test("Worker and workbench safeHttpsUrl reject URLs with embedded credentials", () => {
  for (const helper of [safeHttpsUrl, workbench.safeHttpsUrl]) {
    for (const input of CREDENTIAL_URLS) assert.equal(helper(input), null, input);
    assert.equal(helper(PLAIN_URL), PLAIN_URL);
  }
});

test("Scorecard safeUrl rejects URLs with embedded credentials", () => {
  for (const input of CREDENTIAL_URLS) assert.equal(appSafeUrl(input), "", input);
  assert.equal(appSafeUrl(PLAIN_URL), PLAIN_URL);
  assert.equal(appSafeUrl("http://github.com/foo/bar"), "");
  assert.equal(appSafeUrl("javascript:alert(1)"), "");
  assert.equal(appSafeUrl(null), "");
});

test("Worker drops OtterSec repository URLs with embedded credentials", async () => {
  const original = globalThis.fetch;
  try {
    for (const repoUrl of CREDENTIAL_URLS) {
      globalThis.fetch = async (url, init) => {
        const u = String(url);
        if (u.startsWith("https://verify.osec.io/")) {
          return new Response(JSON.stringify({ is_verified: true, repo_url: repoUrl }), {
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
      const result = await auditProgramLive(PROGRAM, { SOLANA_RPC_URL: "https://rpc.example.com" });
      assert.equal(result.status, 200, JSON.stringify(result.body));
      assert.equal(result.body.verified_build.repo_url, null, repoUrl);
      assert.equal(result.body.verified_build.osec.repo_url, null, repoUrl);
    }
  } finally {
    globalThis.fetch = original;
  }
});

test("Oversized and undersized raw address strings are rejected with 400 before decoding", async () => {
  const original = globalThis.fetch;
  let fetches = 0;
  globalThis.fetch = async () => {
    fetches += 1;
    throw new Error("No upstream request expected for an invalid address");
  };
  try {
    const env = { ASSETS: { fetch: async () => new Response("not found", { status: 404 }) } };
    for (const raw of ["1".repeat(5000), "1".repeat(65), "1".repeat(45), PROGRAM + "1", "1".repeat(31), "abc"]) {
      for (const alias of ["address", "program", "mint"]) {
        const r = await worker.fetch(
          new Request("https://rootsvm.com/api/audit?" + alias + "=" + encodeURIComponent(raw)),
          env
        );
        assert.equal(r.status, 400, alias + " length " + raw.length);
        assert.match(r.headers.get("Content-Type") || "", /application\/json/);
        const body = await r.json();
        assert.match(body.error, /Invalid Solana program address/);
        assert.ok(JSON.stringify(body).length < 300, "error body stays small");
      }
    }
    assert.equal(fetches, 0);
  } finally {
    globalThis.fetch = original;
  }
});

test("Valid 32-byte addresses, including the 32-character System Program, pass the length guard", async () => {
  for (const address of ["11111111111111111111111111111111", PROGRAM]) {
    const result = await auditProgramLive(address, {});
    assert.doesNotMatch(String(result.body.error || ""), /expected 32 to 44 Base58 characters/, address);
  }
});
