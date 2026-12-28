import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import {
  base58Decode,
  classifyPostQuantum,
  classifyUpgradeAuthorityPosture,
  detectInstructionsSysvar,
  detectZkElGamalProof,
  INSTRUCTIONS_SYSVAR,
  isOnCurve,
  isOnCurveAddress,
  labelAuthorityController,
  ZK_ELGAMAL_PROOF_PROGRAM,
} from "../site/sbpf.js";
import { assessMintPostQuantum, TOKEN_2022_PROGRAM, SPL_TOKEN_PROGRAM } from "../worker/mint.js";
import { parseLoaderV4Account } from "../worker/index.js";

test("Ed25519 isOnCurve distinguishes on-curve keys from off-curve PDAs including Token-2022 authority", () => {
  // Known on-curve Solana addresses
  assert.equal(isOnCurveAddress("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"), true);
  assert.equal(isOnCurveAddress("11111111111111111111111111111111"), true);
  // Token-2022 mainnet upgrade authority is off-curve (PDA / multisig)
  assert.equal(isOnCurveAddress("AeLmXCbPaQHGWRLr2saFsEVfmMNuKnxRAbWCT9P5twgz"), false);
  // Metaplex PDA for USDC mint is off-curve
  assert.equal(isOnCurveAddress("3nt5XWDokEjYK3qY8Y3GH95kttAbnQeURG6xa7SERUHE"), false);
  // Invalid inputs return false
  assert.equal(isOnCurve(new Uint8Array(16)), false);
  assert.equal(isOnCurveAddress("not-valid-base58!!!"), false);
});

test("classifyPostQuantum splits on-curve Ed25519 vs off-curve PDA authorities without mislabeling", () => {
  const onCurvePq = classifyPostQuantum(
    ["sol_sha256"],
    { status: "upgradeable", authority: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA" }
  );
  assert.equal(onCurvePq.status, "upgrade_authority_exposed");
  assert.equal(onCurvePq.upgrade_authority_posture, "ed25519_upgradeable");
  assert.match(onCurvePq.summary, /on-curve Ed25519 upgrade authority/);

  const offCurvePq = classifyPostQuantum(
    ["sol_sha256"],
    { status: "upgradeable", authority: "AeLmXCbPaQHGWRLr2saFsEVfmMNuKnxRAbWCT9P5twgz" }
  );
  assert.equal(offCurvePq.status, "upgrade_authority_exposed");
  assert.equal(offCurvePq.upgrade_authority_posture, "pda_or_off_curve_authority");
  assert.match(offCurvePq.summary, /off-curve authority/);
  assert.doesNotMatch(offCurvePq.summary, /Ed25519 upgrade authority/);

  const readyPq = classifyPostQuantum(["sol_sha256"], { status: "immutable" });
  assert.equal(readyPq.status, "pq_ready");
  assert.equal(readyPq.upgrade_authority_posture, "immutable");
  assert.match(readyPq.summary, /Does not cover caller Ed25519 signers/);

  const bn254Pq = classifyPostQuantum(["sol_alt_bn128_pairing"], true);
  assert.equal(bn254Pq.bn254_exposed, true);
  assert.match(bn254Pq.summary, /disputed/);
});

test("ELF scan detects ZK ElGamal Proof as ECC and Instructions sysvar as informational", () => {
  const zkBytes = base58Decode(ZK_ELGAMAL_PROOF_PROGRAM);
  const zkElf = new Uint8Array(96);
  zkElf.set(zkBytes, 32);
  assert.equal(detectZkElGamalProof(zkElf), true);
  assert.equal(detectInstructionsSysvar(zkElf), false);

  const zkPq = classifyPostQuantum(["sol_log_"], true, zkElf);
  assert.equal(zkPq.status, "ecc_bytecode");
  assert.equal(zkPq.uses_zk_elgamal_proof, true);
  assert.equal(zkPq.uses_instructions_sysvar, false);
  assert.equal(zkPq.immutable_ecc_locked, true);
  assert.match(zkPq.summary, /ZK ElGamal Proof/);

  const sysvarBytes = base58Decode(INSTRUCTIONS_SYSVAR);
  const sysvarElf = new Uint8Array(96);
  sysvarElf.set(sysvarBytes, 16);
  assert.equal(detectInstructionsSysvar(sysvarElf), true);
  assert.equal(detectZkElGamalProof(sysvarElf), false);

  const sysvarPq = classifyPostQuantum(["sol_log_"], true, sysvarElf);
  assert.equal(sysvarPq.status, "pq_ready");
  assert.equal(sysvarPq.uses_instructions_sysvar, true);
  assert.match(sysvarPq.summary, /Instructions sysvar/);
});

test("labelAuthorityController maps known governance/multisig owners and uninitialized PDAs", () => {
  assert.equal(labelAuthorityController("SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf", true).label, "Squads v4");
  assert.equal(labelAuthorityController("SMPLecH534NA9acpos4G6x7uf3LWbCAwZQE9e8ZekMu", true).label, "Squads v3");
  assert.equal(labelAuthorityController("GovER5Lthms3bLBqWub97yVrMmEogzX7xNjdXpPPCVZw", true).label, "SPL Governance");
  assert.equal(labelAuthorityController(null, false).label, "Off-curve PDA (uninitialized)");
  const custom = labelAuthorityController("CustomGov1111111111111111111111111111111111", true);
  assert.match(custom.label, /^Program-owned PDA \(/);
});

test("parseLoaderV4Account decodes Finalized, Deployed (on-curve & off-curve), and Retracted headers", () => {
  function buildV4(slot, authorityStr, statusNum, elfPayload) {
    const buf = new Uint8Array(48 + elfPayload.length);
    const dv = new DataView(buf.buffer);
    dv.setUint32(0, slot >>> 0, true);
    dv.setUint32(4, Math.floor(slot / 4294967296), true);
    buf.set(base58Decode(authorityStr), 8);
    dv.setUint32(40, statusNum >>> 0, true);
    dv.setUint32(44, 0, true);
    buf.set(elfPayload, 48);
    return buf;
  }

  const fakeElf = new Uint8Array([0x7f, 0x45, 0x4c, 0x46]);

  // Finalized -> immutable
  const fin = parseLoaderV4Account(buildV4(123456, "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", 2, fakeElf));
  assert.equal(fin.slot, 123456);
  assert.equal(fin.status, "finalized");
  assert.equal(fin.upgradeAuthority.status, "immutable");
  assert.equal(classifyUpgradeAuthorityPosture(fin.upgradeAuthority), "immutable");
  assert.deepEqual(fin.elfRegion, fakeElf);

  // Deployed with on-curve key -> ed25519_upgradeable
  const depOn = parseLoaderV4Account(buildV4(789, "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", 1, fakeElf));
  assert.equal(depOn.status, "deployed");
  assert.equal(depOn.upgradeAuthority.status, "upgradeable");
  assert.equal(depOn.upgradeAuthority.key_kind, "on_curve_ed25519");
  assert.equal(classifyUpgradeAuthorityPosture(depOn.upgradeAuthority), "ed25519_upgradeable");

  // Deployed with off-curve PDA -> pda_or_off_curve_authority
  const depOff = parseLoaderV4Account(buildV4(790, "AeLmXCbPaQHGWRLr2saFsEVfmMNuKnxRAbWCT9P5twgz", 1, fakeElf));
  assert.equal(depOff.upgradeAuthority.key_kind, "off_curve_pda");
  assert.equal(classifyUpgradeAuthorityPosture(depOff.upgradeAuthority), "pda_or_off_curve_authority");

  // Short buffer throws
  assert.throws(() => parseLoaderV4Account(new Uint8Array(20)), /48-byte header/);
});

test("assessMintPostQuantum classifies off-curve authorities, ZK ElGamal dependency, and Token-2022 supply chain", () => {
  const mint = {
    token_program_id: TOKEN_2022_PROGRAM,
    mint_authority: "AeLmXCbPaQHGWRLr2saFsEVfmMNuKnxRAbWCT9P5twgz", // off-curve
    freeze_authority: null,
  };
  const exts = [{ type: 4, name: "ConfidentialTransferMint", authority: null }];
  const res = assessMintPostQuantum(mint, exts, null, {
    controllers: {
      AeLmXCbPaQHGWRLr2saFsEVfmMNuKnxRAbWCT9P5twgz: {
        owner: "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf",
        exists: true,
        label: "Squads v4",
      },
    },
  });
  assert.equal(res.authority_posture, "off_curve_authority_active");
  assert.equal(res.on_curve_authority_count, 0);
  assert.equal(res.off_curve_authority_count, 1);
  assert.equal(res.active_authorities[0].key_kind, "off_curve_pda");
  assert.equal(res.active_authorities[0].controller.label, "Squads v4");
  assert.match(res.flags.find((f) => f.flag === "confidential_transfer").note, /ZkE1Gama1Proof/);
  assert.equal(res.token_program.upgrade_authority_posture, "pda_or_off_curve_authority");

  const splRes = assessMintPostQuantum(
    { token_program_id: SPL_TOKEN_PROGRAM, mint_authority: null, freeze_authority: null },
    [],
    null
  );
  assert.equal(splRes.status, "pq_ready");
  assert.equal(splRes.token_program.upgrade_authority_posture, "immutable");
});

test("scorecard.json has accurate on-curve vs off-curve authority counts and no duplicates", () => {
  const sc = JSON.parse(fs.readFileSync(new URL("../site/data/scorecard.json", import.meta.url), "utf8"));
  let imm = 0, ed = 0, off = 0;
  const seen = new Set();
  for (const r of sc.reports) {
    for (const p of r.programs) {
      assert.ok(!seen.has(p.program), "duplicate program in scorecard: " + p.program);
      seen.add(p.program);
      const posture = p.post_quantum.upgrade_authority_posture;
      if (posture === "immutable") imm++;
      else if (posture === "ed25519_upgradeable") ed++;
      else if (posture === "pda_or_off_curve_authority") off++;
      else assert.fail("unexpected posture: " + posture);
    }
  }
  const total = imm + ed + off;
  assert.ok(total >= 320, "expected expanded registry >= 320 programs, got " + total);
  assert.equal(total, sc.summary.programs);
  assert.equal(imm, sc.summary.post_quantum.immutable_authority);
  assert.equal(ed, sc.summary.post_quantum.ed25519_upgradeable);
  assert.equal(off, sc.summary.post_quantum.pda_or_off_curve_authority);
});

test("mints.json has live-verified SOL and USDC entries with local self-hosted icons", () => {
  const md = JSON.parse(fs.readFileSync(new URL("../site/data/mints.json", import.meta.url), "utf8"));
  assert.equal(md.schema, "rootsvm.mints.v1");
  assert.equal(md.cluster, "solana-mainnet");
  assert.ok(Array.isArray(md.mints) && md.mints.length >= 2);
  const byAddr = new Map(md.mints.map((m) => [m.address, m]));
  const wsol = byAddr.get("So11111111111111111111111111111111111111112");
  const usdc = byAddr.get("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v");
  assert.ok(wsol, "wSOL missing from mints.json");
  assert.ok(usdc, "USDC missing from mints.json");
  assert.equal(wsol.name, "Solana");
  assert.equal(wsol.symbol, "SOL");
  assert.equal(wsol.category, "Native");
  assert.equal(wsol.decimals, 9);
  assert.equal(wsol.is_native_mint, true);
  assert.ok(BigInt(wsol.supply_raw) > 100_000_000n * 1_000_000_000n, "expected live native SOL supply > 100M SOL");
  assert.ok(wsol.native_supply && wsol.native_supply.uncapped === true);
  assert.notEqual(wsol.supply_ui, "0.000000000");
  assert.equal(usdc.symbol, "USDC");
  assert.equal(usdc.category, "Stablecoin · 1:1 USDC:USD");
  assert.equal(usdc.decimals, 6);
  for (const m of md.mints) {
    assert.ok(typeof m.icon === "string" && m.icon.startsWith("/assets/mints/"), "icon must be local: " + m.icon);
    const iconUrl = new URL("../site" + m.icon, import.meta.url);
    assert.ok(fs.existsSync(iconUrl), "missing local icon file: " + m.icon);
    assert.ok(m.post_quantum && typeof m.post_quantum.status === "string");
  }
});
