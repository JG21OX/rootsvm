// Refreshes the on-chain snapshot fields in site/data/mints.json from Solana mainnet.
// Usage:
//   node scripts/refresh-mints.mjs           refresh snapshot fields and rewrite site/data/mints.json
//   node scripts/refresh-mints.mjs --check   read-only drift check; exits 1 if authorities, token
//                                           program, decimals, metadata, or extensions changed
// Environment:
//   SOLANA_RPC_URL       Solana mainnet RPC endpoint (default https://api.mainnet-beta.solana.com)
//   ROOTSVM_AUDIT_URL    RootSVM audit API base (default https://rootsvm.com/api/audit)
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  ACCOUNT_LEN,
  METAPLEX_METADATA_PROGRAM,
  NATIVE_SOL_MINT,
  SPL_TOKEN_PROGRAM,
  TOKEN_2022_PROGRAM,
  applyNativeSolSupply,
  assessMintPostQuantum,
  classifyTokenAccount,
  decodeMetaplexMetadata,
  decodeMintBase,
  formatUiAmount,
  isOnCurveAddress,
  metaplexMetadataPda,
  parseTlvExtensions,
  tokenProgramName,
} from "../worker/mint.js";

const repo = fileURLToPath(new URL("../", import.meta.url));
const MINTS_FILE = path.join(repo, "site/data/mints.json");
const DEFAULT_RPC_URL = "https://api.mainnet-beta.solana.com";
const DEFAULT_AUDIT_URL = "https://rootsvm.com/api/audit";
const COMMITMENT = "finalized";

const args = new Set(process.argv.slice(2));
const checkOnly = args.has("--check");
for (const arg of args) {
  if (arg !== "--check") {
    console.error("Unknown argument: " + arg);
    process.exit(2);
  }
}

const rpcUrl = process.env.SOLANA_RPC_URL || DEFAULT_RPC_URL;
const auditUrl = process.env.ROOTSVM_AUDIT_URL || DEFAULT_AUDIT_URL;

function parseJsonPreservingLargeIntegers(text) {
  return JSON.parse(text.replace(/([:\[,]\s*)(-?\d{16,})(?=\s*[,\]}])/g, '$1"$2"'));
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 20000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function rpc(method, params) {
  let lastError = null;
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      const response = await fetchWithTimeout(rpcUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
      if (response.status === 429 || response.status >= 500) {
        lastError = new Error("RPC " + method + " returned HTTP " + response.status);
        await new Promise((resolve) => setTimeout(resolve, 1500 * (attempt + 1)));
        continue;
      }
      if (!response.ok) throw new Error("RPC " + method + " returned HTTP " + response.status);
      const payload = parseJsonPreservingLargeIntegers(await response.text());
      if (payload.error) throw new Error("RPC " + method + " error: " + (payload.error.message || JSON.stringify(payload.error)));
      return payload.result;
    } catch (err) {
      lastError = err;
      if (attempt < 3) await new Promise((resolve) => setTimeout(resolve, 1500 * (attempt + 1)));
    }
  }
  throw lastError || new Error("RPC " + method + " failed");
}

function accountBytes(account) {
  if (!account || !account.data) return null;
  const data = account.data;
  if (Array.isArray(data) && data[1] === "base64") return new Uint8Array(Buffer.from(data[0], "base64"));
  if (typeof data === "string") return new Uint8Array(Buffer.from(data, "base64"));
  return null;
}

async function getAccounts(addresses) {
  const out = new Map();
  let slot = null;
  for (let i = 0; i < addresses.length; i += 100) {
    const chunk = addresses.slice(i, i + 100);
    const result = await rpc("getMultipleAccounts", [chunk, { encoding: "base64", commitment: COMMITMENT }]);
    if (result && result.context && slot == null) slot = result.context.slot;
    result.value.forEach((account, index) => out.set(chunk[index], { account, slot: result.context ? result.context.slot : null }));
  }
  return { out, slot };
}

async function auditApiPostQuantum(address) {
  try {
    const url = auditUrl.replace(/\/+$/, "") + "?address=" + encodeURIComponent(address) + "&cluster=mainnet";
    const response = await fetchWithTimeout(url, { headers: { accept: "application/json" } });
    if (!response.ok) return null;
    const body = await response.json();
    if (!body || body.kind !== "mint" || body.cluster !== "mainnet" || !body.post_quantum) return null;
    return body;
  } catch {
    return null;
  }
}

function controllerLabel(owner, exists) {
  if (!exists) return "Account not found";
  if (owner === "11111111111111111111111111111111") return "System Program (uninitialized PDA)";
  return "Program-owned account";
}

async function resolveControllers(authorities) {
  const keys = Array.from(new Set(authorities.filter((key) => key && !isOnCurveAddress(key)))).slice(0, 12);
  const controllers = {};
  if (!keys.length) return controllers;
  const { out } = await getAccounts(keys);
  for (const key of keys) {
    const entry = out.get(key);
    const account = entry ? entry.account : null;
    controllers[key] = {
      owner: account ? account.owner : null,
      exists: !!account,
      label: controllerLabel(account ? account.owner : null, !!account),
    };
  }
  return controllers;
}

function authorityKeys(mint, extensions, metadata) {
  const preliminary = assessMintPostQuantum(mint, extensions, metadata);
  return (preliminary.active_authorities || []).map((a) => a.authority);
}

async function snapshotFromRpc(entry, accountInfo, slot) {
  const account = accountInfo.account;
  if (!account) throw new Error(entry.address + ": account not found on mainnet");
  const owner = account.owner;
  if (owner !== SPL_TOKEN_PROGRAM && owner !== TOKEN_2022_PROGRAM) {
    throw new Error(entry.address + ": account is not owned by SPL Token or Token-2022");
  }
  const data = accountBytes(account);
  const cls = classifyTokenAccount(owner, data);
  if (cls.kind !== "mint") throw new Error(entry.address + ": account is not a mint (" + cls.kind + ")");
  const mint = decodeMintBase(entry.address, owner, data);
  const extensions =
    owner === TOKEN_2022_PROGRAM && data.length > ACCOUNT_LEN && data[165] === 1 ? parseTlvExtensions(data) : [];

  const pda = await metaplexMetadataPda(entry.address);
  let metadata = null;
  const metaResult = await rpc("getAccountInfo", [pda.address, { encoding: "base64", commitment: COMMITMENT }]);
  if (metaResult.value && metaResult.value.owner === METAPLEX_METADATA_PROGRAM) {
    try {
      metadata = decodeMetaplexMetadata(pda.address, accountBytes(metaResult.value));
      if (metadata.mint !== entry.address) metadata = null;
    } catch {
      metadata = null;
    }
  }

  const controllers = await resolveControllers(authorityKeys(mint, extensions, metadata));
  const postQuantum = assessMintPostQuantum(mint, extensions, metadata, { controllers });

  const snapshot = {
    rpc_slot: accountInfo.slot ?? slot,
    token_program: tokenProgramName(owner),
    token_program_id: owner,
    decimals: mint.decimals,
    supply_raw: mint.supply_raw,
    supply_ui: mint.supply_ui ?? formatUiAmount(mint.supply_raw, mint.decimals),
    mint_authority: mint.mint_authority ?? null,
    freeze_authority: mint.freeze_authority ?? null,
    metadata_source: extensions.some((e) => e.type === 19) ? "token-2022" : metadata ? "metaplex" : null,
    metaplex_metadata: metadata ? { ...metadata, pda_bump: pda.bump } : null,
    extension_count: extensions.length,
    extensions,
    post_quantum: postQuantum,
  };

  if (entry.address === NATIVE_SOL_MINT) {
    const supply = await rpc("getSupply", [{ excludeNonCirculatingAccountsList: true, commitment: COMMITMENT }]);
    const value = supply && supply.value;
    if (!value || value.total == null) throw new Error("getSupply returned no total supply");
    Object.assign(
      snapshot,
      applyNativeSolSupply(
        { mint: entry.address, decimals: mint.decimals, supply_raw: mint.supply_raw },
        {
          slot: supply.context ? supply.context.slot : null,
          total: String(value.total),
          circulating: value.circulating != null ? String(value.circulating) : null,
          nonCirculating: value.nonCirculating != null ? String(value.nonCirculating) : null,
        }
      )
    );
  }
  return snapshot;
}

function mergeAuditPostQuantum(snapshot, audit) {
  if (!audit || !audit.post_quantum) return snapshot;
  const live = audit.post_quantum;
  const sameAuthorities =
    JSON.stringify((live.active_authorities || []).map((a) => [a.role, a.authority])) ===
    JSON.stringify((snapshot.post_quantum.active_authorities || []).map((a) => [a.role, a.authority]));
  if (!sameAuthorities) return snapshot;
  const merged = { ...snapshot, post_quantum: { ...snapshot.post_quantum, ...live } };
  if (live.token_program) merged.post_quantum.token_program = live.token_program;
  return merged;
}

function extensionSignature(extensions) {
  return (extensions || []).map((e) => {
    const copy = { ...e };
    delete copy.withheld_amount;
    return copy;
  });
}

function authoritySignature(entry) {
  const md = entry.metaplex_metadata || null;
  const inline = (entry.extensions || []).find((e) => e && e.type === 19) || null;
  const t22 = entry.token_2022_metadata || (inline ? { update_authority: inline.update_authority ?? null } : null);
  return {
    token_program_id: entry.token_program_id ?? null,
    decimals: entry.decimals ?? null,
    mint_authority: entry.mint_authority ?? null,
    freeze_authority: entry.freeze_authority ?? null,
    metadata_update_authority: md ? md.update_authority ?? null : t22 ? t22.update_authority ?? null : null,
    metadata_is_mutable: md ? md.is_mutable ?? null : null,
    extensions: extensionSignature(entry.extensions),
  };
}

function diffAuthorities(before, after) {
  const a = authoritySignature(before);
  const b = authoritySignature(after);
  const changes = [];
  for (const key of Object.keys(a)) {
    if (JSON.stringify(a[key]) !== JSON.stringify(b[key])) {
      changes.push({ field: key, committed: a[key], live: b[key] });
    }
  }
  return changes;
}

function generatedAt(date) {
  const iso = date.toISOString().replace(/\.\d{3}Z$/, "Z");
  const parts = Object.fromEntries(
    new Intl.DateTimeFormat("en-US", {
      timeZone: "America/Chicago",
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hourCycle: "h23",
      timeZoneName: "short",
    })
      .formatToParts(date)
      .map((p) => [p.type, p.value])
  );
  const local = parts.year + "-" + parts.month + "-" + parts.day + "T" + parts.hour + ":" + parts.minute + ":" + parts.second;
  const offsetMin = (Date.parse(local + "Z") - Date.parse(iso.slice(0, 19) + "Z")) / 60000;
  const abs = Math.abs(offsetMin);
  const off = (offsetMin <= 0 ? "-" : "+") + String(Math.floor(abs / 60)).padStart(2, "0") + ":" + String(abs % 60).padStart(2, "0");
  return { utc: iso, local: local + off, local_zone: parts.timeZoneName, local_tz: "America/Chicago" };
}

function applySnapshot(entry, snapshot) {
  const next = { ...entry };
  for (const key of [
    "rpc_slot",
    "token_program",
    "token_program_id",
    "decimals",
    "supply_raw",
    "supply_ui",
    "mint_authority",
    "freeze_authority",
    "metadata_source",
    "metaplex_metadata",
    "extension_count",
    "extensions",
    "post_quantum",
  ]) {
    next[key] = snapshot[key];
  }
  if (entry.address === NATIVE_SOL_MINT) {
    for (const key of ["is_native_mint", "spl_mint_supply", "supply_note", "native_supply"]) {
      if (snapshot[key] !== undefined) next[key] = snapshot[key];
    }
  }
  if (snapshot.metadata_source === "token-2022") {
    const tm = (snapshot.extensions || []).find((x) => x.type === 19);
    if (tm) {
      next.token_2022_metadata = {
        metadata_address: tm.metadata_mint,
        update_authority: tm.update_authority ?? null,
        name: tm.token_name,
        symbol: tm.token_symbol,
        uri: tm.uri,
      };
    }
  }
  return next;
}

async function main() {
  const registry = JSON.parse(fs.readFileSync(MINTS_FILE, "utf8"));
  if (!Array.isArray(registry.mints) || !registry.mints.length) throw new Error("site/data/mints.json has no mints");
  const addresses = registry.mints.map((m) => m.address);
  const { out, slot } = await getAccounts(addresses);

  const refreshed = [];
  const drift = [];
  for (const entry of registry.mints) {
    let snapshot = await snapshotFromRpc(entry, out.get(entry.address), slot);
    const audit = await auditApiPostQuantum(entry.address);
    snapshot = mergeAuditPostQuantum(snapshot, audit);
    const changes = diffAuthorities(entry, snapshot);
    if (changes.length) drift.push({ symbol: entry.symbol, address: entry.address, changes });
    refreshed.push(applySnapshot(entry, snapshot));
    const supplyChanged = String(entry.supply_raw) !== String(snapshot.supply_raw);
    console.log(
      (entry.symbol || entry.address) +
        " " +
        entry.address +
        ": " +
        snapshot.token_program +
        ", slot " +
        snapshot.rpc_slot +
        ", supply " +
        snapshot.supply_ui +
        (supplyChanged ? " (supply changed)" : "") +
        (changes.length ? ", authority/extension drift: " + changes.map((c) => c.field).join(", ") : ", authorities and extensions unchanged")
    );
  }

  if (checkOnly) {
    if (drift.length) {
      console.log("Drift detected in " + drift.length + " mint(s):");
      console.log(JSON.stringify(drift, null, 2));
      process.exit(1);
    }
    console.log("No authority or extension drift across " + refreshed.length + " mints.");
    return;
  }

  const next = { ...registry, generated_at: generatedAt(new Date()), mints: refreshed };
  fs.writeFileSync(MINTS_FILE, JSON.stringify(next, null, 2) + "\n");
  console.log("Updated site/data/mints.json (" + refreshed.length + " mints).");
  if (drift.length) console.log("Note: authority or extension changes were written for " + drift.length + " mint(s). Review before committing.");
}

main().catch((err) => {
  console.error("refresh-mints failed: " + (err && err.message ? err.message : String(err)));
  process.exit(2);
});
