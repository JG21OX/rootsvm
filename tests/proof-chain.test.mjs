import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  buildProofChain,
  extractAcceptedBountyProofs,
  extractAcceptedDirectoryProofs,
  fetchLeanProofsForProgram,
  resetLeanCache,
} from "../worker/proof-chain.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const LEAN_AMM_ID = "E7t84KhzNoYonT5UmzYKPVvW3WJKazj2Q34A1fhiCDJs";
const TOKEN_PROGRAM_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const UPGRADE_AUTH = "FPgQsNzM9kyPYP9bVM5513mDJNbqKGLkAtirSGC9h37F";

function linkById(chain, id) {
  return chain.links.find((l) => l.id === id);
}

test("model_proof marks accepted MODEL_LEVEL bounty proofs as proved with bounty links", () => {
  const bountiesPayload = {
    bounties: [
      {
        address: "FcoSNPWHAzwR5ztFx6zMsMM4BQozhET7FHJE4EGVCNFz",
        state: "closed",
        closed: { how: "released" },
        program_id: LEAN_AMM_ID,
        winner: "331nEBz4i3XjyaUHVyHnpw9xBoW7D6P1qMPnUPd76Mth",
        statement_hash: "bb9a12efdb00bfeb8cd6adbf1215b8638f8ddd00867e4b1c70f0ddb88c9d8af3",
        statement: {
          title: "Lean AMM v2 · Swap reserves and fees",
          flags: ["MODEL_LEVEL", "NO_SANITY"],
          cluster: "mainnet-beta",
        },
      },
    ],
  };

  const proofs = extractAcceptedBountyProofs(bountiesPayload, LEAN_AMM_ID, "mainnet");
  assert.equal(proofs.length, 1);
  assert.equal(proofs[0].level, "model-level");
  assert.equal(proofs[0].url, "https://leanclient.app/bounties/FcoSNPWHAzwR5ztFx6zMsMM4BQozhET7FHJE4EGVCNFz");

  const chain = buildProofChain({
    programId: LEAN_AMM_ID,
    cluster: "mainnet",
    upgradeAuthority: { status: "upgradeable", authority: UPGRADE_AUTH },
    verifiedBuild: { status: "unverified" },
    leanProofs: { ok: true, proofs },
  });

  const model = linkById(chain, "model_proof");
  assert.equal(model.status, "proved");
  assert.equal(model.level, "model-level");
  assert.match(model.summary, /model-level/i);
  assert.equal(model.evidence.proofs.length, 1);
  assert.equal(model.links[0].url, "https://leanclient.app/bounties/FcoSNPWHAzwR5ztFx6zMsMM4BQozhET7FHJE4EGVCNFz");

  assert.equal(chain.summary.total, 5);
  assert.equal(chain.summary.proved, 1);
  assert.equal(chain.summary.checked, 0);
  assert.equal(chain.summary.not_checked, 3);
  assert.equal(chain.summary.broken, 1);
});

test("rejected-only submission_list does not count as an accepted proof", () => {
  const bountiesPayload = {
    bounties: [
      {
        address: "BountyRejected111111111111111111111111111111",
        state: "open",
        program_id: LEAN_AMM_ID,
        winner: null,
        submission_list: [
          { status: "rejected", verdict: { result: "rejected" } },
          { status: "rejected", verdict: { result: "rejected" } },
        ],
        statement: {
          title: "Unproven property",
          flags: ["MODEL_LEVEL"],
          cluster: "mainnet-beta",
        },
      },
    ],
  };

  const proofs = extractAcceptedBountyProofs(bountiesPayload, LEAN_AMM_ID, "mainnet");
  assert.equal(proofs.length, 0);

  const chain = buildProofChain({
    programId: LEAN_AMM_ID,
    cluster: "mainnet",
    upgradeAuthority: { status: "immutable", authority: null },
    verifiedBuild: { status: "unverified" },
    leanProofs: { ok: true, proofs },
  });

  const model = linkById(chain, "model_proof");
  assert.equal(model.status, "not_checked");
  assert.equal(model.evidence.count, 0);
});

test("submission_list with at least one accepted submission counts as proved", () => {
  const bountiesPayload = {
    bounties: [
      {
        address: "BountyAccepted111111111111111111111111111111",
        state: "closed",
        program_id: LEAN_AMM_ID,
        submission_list: [
          { status: "rejected", verdict: { result: "rejected" } },
          { status: "accepted", verdict: { result: "accepted" } },
        ],
        statement: {
          title: "Accepted after retry",
          flags: ["MODEL_LEVEL"],
          cluster: "mainnet-beta",
        },
      },
    ],
  };

  const proofs = extractAcceptedBountyProofs(bountiesPayload, LEAN_AMM_ID, "mainnet");
  assert.equal(proofs.length, 1);
  assert.equal(proofs[0].title, "Accepted after retry");
});

test("extractAcceptedDirectoryProofs includes non-bounty free_proofs and deduplicates by statement_hash", () => {
  const sharedHash = "a".repeat(64);
  const uniqueHash = "b".repeat(64);
  const programPayload = {
    program: {
      address: LEAN_AMM_ID,
      cluster: "mainnet-beta",
      free_proofs: [
        {
          id: "dup1",
          program: LEAN_AMM_ID,
          state: "accepted",
          title: "Duplicate of bounty statement",
          statement_hash: sharedHash,
        },
        {
          id: "dir1",
          program: LEAN_AMM_ID,
          state: "accepted",
          title: "Directory-only invariant",
          statement_hash: uniqueHash,
          subject: "model",
        },
        {
          id: "rej1",
          program: LEAN_AMM_ID,
          state: "rejected",
          title: "Rejected directory submission",
          statement_hash: "c".repeat(64),
        },
        {
          id: "wrongprog",
          program: TOKEN_PROGRAM_ID,
          state: "accepted",
          title: "Wrong program attribution",
          statement_hash: "d".repeat(64),
        },
      ],
    },
  };

  const proofs = extractAcceptedDirectoryProofs(
    programPayload,
    LEAN_AMM_ID,
    "mainnet",
    "https://leanclient.app",
    new Set([sharedHash])
  );
  assert.equal(proofs.length, 1);
  assert.equal(proofs[0].source, "lean_directory");
  assert.equal(proofs[0].title, "Directory-only invariant");
  assert.equal(proofs[0].level, "model-level");
  assert.equal(proofs[0].url, "https://leanclient.app/directory");
});

test("fetchLeanProofsForProgram handles API failure gracefully and never throws", async () => {
  resetLeanCache();
  const failingFetch = async () => {
    throw new Error("ECONNREFUSED");
  };

  const leanProofs = await fetchLeanProofsForProgram(LEAN_AMM_ID, {
    fetchImpl: failingFetch,
    cache: null,
    timeoutMs: 1000,
  });

  assert.equal(leanProofs.ok, false);
  assert.equal(leanProofs.proofs.length, 0);

  const chain = buildProofChain({
    programId: LEAN_AMM_ID,
    cluster: "mainnet",
    upgradeAuthority: { status: "immutable", authority: null },
    verifiedBuild: { status: "unverified" },
    leanProofs,
  });

  const model = linkById(chain, "model_proof");
  assert.equal(model.status, "not_checked");
  assert.match(model.summary, /unavailable/i);
  assert.equal(model.evidence.available, false);
});

test("fetchLeanProofsForProgram caches responses for 15 minutes", async () => {
  resetLeanCache();
  let calls = 0;
  let clock = 1_000_000;
  const mockFetch = async (url) => {
    calls += 1;
    if (url.endsWith("/api/bounties")) {
      return new Response(JSON.stringify({ bounties: [] }), { status: 200 });
    }
    return new Response(null, { status: 404 });
  };

  const first = await fetchLeanProofsForProgram(TOKEN_PROGRAM_ID, {
    fetchImpl: mockFetch,
    cache: null,
    now: () => clock,
  });
  assert.equal(first.ok, true);
  assert.equal(calls, 2);

  // Within 15 minutes -> served from memory cache, zero extra fetches
  clock += 5 * 60 * 1000;
  const second = await fetchLeanProofsForProgram(TOKEN_PROGRAM_ID, {
    fetchImpl: mockFetch,
    cache: null,
    now: () => clock,
  });
  assert.equal(second.ok, true);
  assert.equal(calls, 2);

  // After 15 minutes -> re-fetched
  clock += 11 * 60 * 1000;
  const third = await fetchLeanProofsForProgram(TOKEN_PROGRAM_ID, {
    fetchImpl: mockFetch,
    cache: null,
    now: () => clock,
  });
  assert.equal(third.ok, true);
  assert.equal(calls, 4);
});

test("verified build states map to bytecode_matches_source and compiler links", () => {
  const matchChain = buildProofChain({
    programId: TOKEN_PROGRAM_ID,
    cluster: "mainnet",
    upgradeAuthority: { status: "immutable", authority: null },
    verifiedBuild: {
      status: "match",
      source: "ottersec_solana_verify",
      matched_digest: "padded_sha256",
      published_hash: "a".repeat(64),
      repo_url: "https://github.com/example/prog",
      commit: "abc1234",
      osec: { toolchain: "solanafoundation/solana-verifiable-build:2.1.0" },
    },
    leanProofs: { ok: true, proofs: [] },
  });

  assert.equal(linkById(matchChain, "bytecode_matches_source").status, "checked");
  assert.equal(linkById(matchChain, "bytecode_matches_source").links[0].url, "https://github.com/example/prog");
  assert.equal(linkById(matchChain, "compiler").status, "checked");
  assert.match(linkById(matchChain, "compiler").summary, /solana-verifiable-build:2.1.0/);
  assert.equal(linkById(matchChain, "source_matches_model").status, "not_checked");

  const mismatchChain = buildProofChain({
    programId: TOKEN_PROGRAM_ID,
    cluster: "mainnet",
    upgradeAuthority: { status: "immutable", authority: null },
    verifiedBuild: {
      status: "mismatch",
      source: "ottersec_solana_verify",
      published_hash: "b".repeat(64),
      repo_url: "https://github.com/example/prog",
    },
    leanProofs: { ok: true, proofs: [] },
  });

  assert.equal(linkById(mismatchChain, "bytecode_matches_source").status, "broken");
  assert.equal(linkById(mismatchChain, "compiler").status, "not_checked");
  assert.match(linkById(mismatchChain, "compiler").summary, /compiler trusted, not verified/i);

  const noBuildChain = buildProofChain({
    programId: TOKEN_PROGRAM_ID,
    cluster: "mainnet",
    upgradeAuthority: { status: "immutable", authority: null },
    verifiedBuild: { status: "unverified" },
    leanProofs: { ok: true, proofs: [] },
  });

  assert.equal(linkById(noBuildChain, "bytecode_matches_source").status, "not_checked");
  assert.equal(linkById(noBuildChain, "compiler").status, "not_checked");
});

test("frozen link distinguishes immutable vs upgradeable programs", () => {
  const immutableChain = buildProofChain({
    programId: TOKEN_PROGRAM_ID,
    cluster: "mainnet",
    upgradeAuthority: { status: "immutable", authority: null, note: "Legacy BPF loader programs are permanently immutable." },
    verifiedBuild: { status: "unverified" },
    leanProofs: { ok: true, proofs: [] },
  });
  const frozenOk = linkById(immutableChain, "frozen");
  assert.equal(frozenOk.status, "checked");
  assert.equal(frozenOk.evidence.authority, null);

  const upgradeableChain = buildProofChain({
    programId: LEAN_AMM_ID,
    cluster: "mainnet",
    upgradeAuthority: { status: "upgradeable", authority: UPGRADE_AUTH, key_kind: "on_curve_ed25519" },
    verifiedBuild: { status: "unverified" },
    leanProofs: { ok: true, proofs: [] },
  });
  const frozenBroken = linkById(upgradeableChain, "frozen");
  assert.equal(frozenBroken.status, "broken");
  assert.equal(frozenBroken.evidence.authority, UPGRADE_AUTH);
  assert.ok(frozenBroken.summary.includes(UPGRADE_AUTH));
  assert.match(frozenBroken.summary, /replace the code/i);
});

test("cluster filtering prevents mainnet bounties from attaching to devnet audits", () => {
  const bountiesPayload = {
    bounties: [
      {
        address: "FcoSNPWHAzwR5ztFx6zMsMM4BQozhET7FHJE4EGVCNFz",
        state: "closed",
        closed: { how: "released" },
        program_id: LEAN_AMM_ID,
        statement: { title: "Mainnet bounty", flags: ["MODEL_LEVEL"], cluster: "mainnet-beta" },
      },
    ],
  };
  assert.equal(extractAcceptedBountyProofs(bountiesPayload, LEAN_AMM_ID, "devnet").length, 0);
  assert.equal(extractAcceptedBountyProofs(bountiesPayload, LEAN_AMM_ID, "mainnet").length, 1);
});

test("site workbench and styles include Proof chain UI and footnote", () => {
  const wb = fs.readFileSync(path.join(ROOT, "site/workbench.js"), "utf8");
  const css = fs.readFileSync(path.join(ROOT, "site/styles.css"), "utf8");
  assert.ok(wb.includes("renderProofChainSection"));
  assert.ok(wb.includes("not a safety rating"));
  assert.ok(css.includes(".proof-chain-panel"));
  assert.ok(css.includes(".pc-proved"));
  assert.ok(css.includes(".pc-checked"));
  assert.ok(css.includes(".pc-not-checked"));
  assert.ok(css.includes(".pc-broken"));
});
