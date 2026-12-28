// Node unit tests for RootSVM SPL Token and Token-2022 mint verification.
// Fixtures are mainnet account data captured from Solana mainnet RPC.
// Run: node --test tests/

import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  SPL_TOKEN_PROGRAM,
  TOKEN_2022_PROGRAM,
  assessMintPostQuantum,
  classifyTokenAccount,
  decodeMetaplexMetadata,
  NATIVE_SOL_MINT,
  applyNativeSolSupply,
  decodeMintBase,
  formatUiAmount,
  isOnCurve,
  metaplexMetadataPda,
  parseTlvExtensions,
} from "../worker/mint.js";
import { base58Decode } from "../site/sbpf.js";
import worker from "../worker/index.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const fixture = (name) => new Uint8Array(fs.readFileSync(path.join(here, "fixtures", name)));

const USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const PYUSD = "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo";
const JUP = "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN";
const USDC_TOKEN_ACCOUNT = "FzbcyEZ9m8xjtergWgWDq7mfPoHEbboBF791B6cTpzbq";

test("USDC: SPL Token mint layout decodes exactly", () => {
  const m = decodeMintBase(USDC, SPL_TOKEN_PROGRAM, fixture("usdc-mint.bin"));
  assert.equal(m.token_program, "SPL Token");
  assert.equal(m.mint_authority, "BJE5MMbqXjVwjAF7oxwPYXnTXDyspzZyt4vwenNw5ruG");
  assert.equal(m.freeze_authority, "7dGbd2QZcCKcTndnHcTL8q7SMVXAkp688NTQYwrRCrar");
  assert.equal(m.decimals, 6);
  assert.equal(m.is_initialized, true);
  assert.match(m.supply_raw, /^\d+$/);
  assert.equal(m.supply_ui, formatUiAmount(m.supply_raw, 6));
  assert.equal(classifyTokenAccount(SPL_TOKEN_PROGRAM, fixture("usdc-mint.bin")).kind, "mint");
});

test("JUP: revoked mint and freeze authorities decode to null", () => {
  const m = decodeMintBase(JUP, SPL_TOKEN_PROGRAM, fixture("jup-mint.bin"));
  assert.equal(m.mint_authority, null);
  assert.equal(m.freeze_authority, null);
});

test("u64 supply keeps full precision beyond Number.MAX_SAFE_INTEGER", () => {
  const data = new Uint8Array(fixture("usdc-mint.bin"));
  const big = 18446744073709551615n;
  for (let i = 0; i < 8; i++) data[36 + i] = Number((big >> BigInt(8 * i)) & 0xffn);
  const m = decodeMintBase(USDC, SPL_TOKEN_PROGRAM, data);
  assert.equal(m.supply_raw, "18446744073709551615");
  assert.equal(m.supply_ui, "18,446,744,073,709.551615");
});

test("PYUSD: Token-2022 mint with TLV extensions, including ConfidentialTransferMint", () => {
  const data = fixture("pyusd-mint.bin");
  assert.equal(data.length, 866);
  assert.equal(data[165], 1);
  const cls = classifyTokenAccount(TOKEN_2022_PROGRAM, data);
  assert.equal(cls.kind, "mint");
  const m = decodeMintBase(PYUSD, TOKEN_2022_PROGRAM, data);
  assert.equal(m.token_program, "Token-2022");
  assert.equal(m.mint_authority, "DRXA1H9SjZPyPCEeuAWpfwk8GqVW6dZsKFAtdfpFwApX");
  assert.equal(m.freeze_authority, "2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk");
  assert.equal(m.decimals, 6);

  const exts = parseTlvExtensions(data);
  assert.deepEqual(
    exts.map((e) => e.name),
    [
      "MintCloseAuthority",
      "PermanentDelegate",
      "TransferFeeConfig",
      "ConfidentialTransferMint",
      "ConfidentialTransferFeeConfig",
      "TransferHook",
      "MetadataPointer",
      "TokenMetadata",
    ]
  );
  const byName = Object.fromEntries(exts.map((e) => [e.name, e]));
  assert.equal(byName.PermanentDelegate.delegate, "2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk");
  assert.equal(byName.MintCloseAuthority.close_authority, "2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk");
  assert.equal(byName.TransferFeeConfig.transfer_fee_config_authority, "2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk");
  assert.equal(byName.TransferFeeConfig.transfer_fee_basis_points, 0);
  assert.equal(byName.ConfidentialTransferMint.authority, "2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk");
  assert.equal(byName.ConfidentialTransferMint.auto_approve_new_accounts, false);
  assert.equal(byName.TransferHook.authority, "2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk");
  assert.equal(byName.TransferHook.program_id, null);
  assert.equal(byName.MetadataPointer.metadata_address, PYUSD);
  assert.equal(byName.TokenMetadata.name, "TokenMetadata");
  assert.equal(exts.find((e) => e.type === 19).name, "TokenMetadata");
  assert.equal(byName.TokenMetadata.token_name, "PayPal USD");
  assert.equal(byName.TokenMetadata.token_symbol, "PYUSD");
  assert.equal(byName.TokenMetadata.update_authority, "2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk");

  const pq = assessMintPostQuantum(m, exts, null);
  assert.equal(pq.status, "authority_exposed");
  assert.equal(pq.confidential_transfer, true);
  assert.ok(pq.flags.some((f) => f.flag === "confidential_transfer"));
  assert.ok(pq.flags.some((f) => f.flag === "permanent_delegate"));
  assert.ok(pq.active_authorities.some((a) => a.role === "Permanent delegate"));
  assert.equal(pq.token_program.registry_status, "ecc_bytecode");
});

test("Token account is classified with its mint address", () => {
  const cls = classifyTokenAccount(SPL_TOKEN_PROGRAM, fixture("usdc-token-account.bin"));
  assert.equal(cls.kind, "token_account");
  assert.equal(cls.mint, USDC);
});

test("Metaplex metadata decodes for USDC and JUP", () => {
  const usdc = decodeMetaplexMetadata("5x38Kp4hvdomTCnCrAny4UtMUt5rQBdB6px2K1Ui45Wq", fixture("usdc-metaplex-metadata.bin"));
  assert.equal(usdc.mint, USDC);
  assert.equal(usdc.name, "USD Coin");
  assert.equal(usdc.symbol, "USDC");
  assert.equal(usdc.update_authority, "2wmVCSfPxGPjrnMMn7rchp4uaeoTqN39mXFC2zhPdri9");
  assert.equal(usdc.is_mutable, true);
  const jup = decodeMetaplexMetadata("5pddDLA4taryBwRYGdtKmS9qkwssXD8vHECeNbCZnwUy", fixture("jup-metaplex-metadata.bin"));
  assert.equal(jup.mint, JUP);
  assert.equal(jup.symbol, "JUP");
});

test("Metaplex metadata PDA derivation matches mainnet USDC and JUP accounts", async () => {
  assert.equal((await metaplexMetadataPda(USDC)).address, "5x38Kp4hvdomTCnCrAny4UtMUt5rQBdB6px2K1Ui45Wq");
  assert.equal((await metaplexMetadataPda(JUP)).address, "5pddDLA4taryBwRYGdtKmS9qkwssXD8vHECeNbCZnwUy");
});

test("Ed25519 on-curve check: program IDs are on curve, PDAs are off curve", async () => {
  assert.equal(isOnCurve(base58Decode(SPL_TOKEN_PROGRAM)), true);
  const pda = await metaplexMetadataPda(USDC);
  assert.equal(isOnCurve(base58Decode(pda.address)), false);
});

test("Mint with every authority revoked is pq_ready", () => {
  const m = decodeMintBase(JUP, SPL_TOKEN_PROGRAM, fixture("jup-mint.bin"));
  const pq = assessMintPostQuantum(m, [], { update_authority: "x", is_mutable: false });
  assert.equal(pq.status, "pq_ready");
  assert.equal(pq.authority_posture, "immutable_authorities");
  assert.equal(pq.active_authorities.length, 0);
});

// Worker routing with mocked RPC responses built from the fixtures.
function mockRpc(accounts) {
  const original = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const u = String(url);
    if (u.includes("verify.osec.io")) return new Response(JSON.stringify({ is_verified: false }), { status: 200 });
    const body = JSON.parse(init.body);
    if (body.method === "getAccountInfo") {
      const acct = accounts[body.params[0]] || null;
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          result: {
            context: { slot: 1 },
            value: acct
              ? { owner: acct.owner, executable: !!acct.executable, lamports: 1, data: [Buffer.from(acct.data).toString("base64"), "base64"] }
              : null,
          },
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    }
    return new Response("{}", { status: 500 });
  };
  return () => {
    globalThis.fetch = original;
  };
}

const env = { ASSETS: { fetch: async () => new Response("asset") } };

test("Worker /api/audit returns mint reports and token account errors", async () => {
  const restore = mockRpc({
    [USDC]: { owner: SPL_TOKEN_PROGRAM, data: fixture("usdc-mint.bin") },
    [PYUSD]: { owner: TOKEN_2022_PROGRAM, data: fixture("pyusd-mint.bin") },
    [USDC_TOKEN_ACCOUNT]: { owner: SPL_TOKEN_PROGRAM, data: fixture("usdc-token-account.bin") },
    "5x38Kp4hvdomTCnCrAny4UtMUt5rQBdB6px2K1Ui45Wq": { owner: "metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s", data: fixture("usdc-metaplex-metadata.bin") },
  });
  try {
    let r = await worker.fetch(new Request("https://rootsvm.com/api/audit?program=" + USDC), env);
    let j = await r.json();
    assert.equal(r.status, 200);
    assert.equal(j.kind, "mint");
    assert.equal(j.name, "USD Coin");
    assert.equal(j.metaplex_metadata.symbol, "USDC");

    r = await worker.fetch(new Request("https://rootsvm.com/api/audit?program=" + PYUSD), env);
    j = await r.json();
    assert.equal(j.kind, "mint");
    assert.equal(j.symbol, "PYUSD");
    assert.equal(j.extension_count, 8);

    r = await worker.fetch(new Request("https://rootsvm.com/api/audit?program=" + USDC_TOKEN_ACCOUNT), env);
    j = await r.json();
    assert.equal(r.status, 400);
    assert.equal(j.kind, "token_account");
    assert.equal(j.mint, USDC);

    r = await worker.fetch(new Request("https://rootsvm.com/mint/" + USDC), env);
    assert.equal(r.status, 200);
    assert.equal(await r.text(), "asset");
  } finally {
    restore();
  }
});

test("applyNativeSolSupply overrides SPL native mint 0 supply with live getSupply total", () => {
  const baseMint = { mint: NATIVE_SOL_MINT, decimals: 9, supply_raw: "0", supply_ui: "0.000000000" };
  const applied = applyNativeSolSupply(baseMint, {
    slot: 486773533,
    total: "639977788732566301",
    circulating: "596691501735735144",
    nonCirculating: "43286286996831157",
  });
  assert.equal(applied.is_native_mint, true);
  assert.equal(applied.spl_mint_supply, "0");
  assert.equal(applied.supply_raw, "639977788732566301");
  assert.equal(applied.supply_ui, "639,977,788.732566301");
  assert.equal(applied.native_supply.uncapped, true);
  assert.match(applied.supply_note, /Native SOL total supply \(uncapped/);

  const fallback = applyNativeSolSupply(baseMint, null);
  assert.equal(fallback.is_native_mint, true);
  assert.equal(fallback.native_supply, null);
  assert.match(fallback.supply_note, /unavailable/i);

  const nonNative = applyNativeSolSupply({ mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", decimals: 6, supply_raw: "100" }, { total: 999 });
  assert.deepEqual(nonNative, {});
});
