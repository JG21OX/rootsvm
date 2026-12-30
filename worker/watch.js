// RootSVM upgrade watch: a daily check of the mainnet registry that records program and mint changes.

import { base58Encode, decodeBase64 } from "../site/sbpf.js";
import {
  TOKEN_2022_PROGRAM,
  classifyTokenAccount,
  decodeMintBase,
  isTokenProgram,
  parseTlvExtensions,
} from "./mint.js";
import { WATCH_MINTS, WATCH_PROGRAMS } from "./watch-registry.js";

export const STATE_KEY = "watch:state";
export const CHANGES_KEY = "watch:changes";
export const MAX_CHANGES = 1000;
export const ACCOUNTS_PER_CALL = 100;
const PROGRAMDATA_HEADER_LEN = 45;
const BPF_UPGRADEABLE_LOADER = "BPFLoaderUpgradeab1e11111111111111111111111";
const RPC_TIMEOUT_MS = 15000;

// Authority fields decoded by parseTlvExtensions, keyed by extension type.
const EXTENSION_AUTHORITY_FIELDS = {
  1: ["transfer_fee_config_authority", "withdraw_withheld_authority"],
  3: ["close_authority"],
  4: ["authority"],
  10: ["rate_authority"],
  12: ["delegate"],
  14: ["authority"],
  16: ["authority"],
  18: ["authority"],
  19: ["update_authority"],
  20: ["authority"],
  22: ["authority"],
  25: ["authority"],
  26: ["authority"],
};

export const CHANGE_LABELS = {
  program_upgraded: "Program upgraded",
  upgrade_authority_changed: "Upgrade authority changed",
  program_frozen: "Program frozen",
  program_closed: "Program closed",
  mint_authority_changed: "Mint authority changed",
  mint_authority_revoked: "Mint authority revoked",
  freeze_authority_changed: "Freeze authority changed",
  freeze_authority_revoked: "Freeze authority revoked",
  extension_authority_changed: "Extension authority changed",
};

function readU32LE(bytes, offset) {
  return new DataView(bytes.buffer, bytes.byteOffset + offset, 4).getUint32(0, true);
}

function readU64LE(bytes, offset) {
  const view = new DataView(bytes.buffer, bytes.byteOffset + offset, 8);
  return view.getUint32(4, true) * 4294967296 + view.getUint32(0, true);
}

function chunks(list, size) {
  const out = [];
  for (let i = 0; i < list.length; i += size) out.push(list.slice(i, i + size));
  return out;
}

async function rpcCall(rpcUrls, method, params, fetchImpl) {
  let lastErr = null;
  for (const rpcUrl of rpcUrls) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), RPC_TIMEOUT_MS);
    try {
      const resp = await fetchImpl(rpcUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
      if (!resp.ok) {
        lastErr = new Error("Solana RPC returned HTTP " + resp.status);
        continue;
      }
      const payload = await resp.json();
      if (payload.error) {
        lastErr = new Error("Solana RPC error: " + (payload.error.message || JSON.stringify(payload.error)));
        continue;
      }
      return payload.result;
    } catch (err) {
      lastErr = err;
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastErr || new Error("All Solana RPC endpoints failed");
}

function accountData(value) {
  const field = value && value.data;
  return Array.isArray(field) && field[0] ? decodeBase64(field[0]) : new Uint8Array(0);
}

// Reads the 45-byte ProgramData header: state u32, slot u64, Option<Pubkey> upgrade authority.
function decodeProgramDataHeader(bytes) {
  if (bytes.length < PROGRAMDATA_HEADER_LEN || readU32LE(bytes, 0) !== 3) return null;
  const option = bytes[12];
  if (option !== 0 && option !== 1) return null;
  return {
    deployed_slot: readU64LE(bytes, 4),
    upgrade_authority: option === 1 ? base58Encode(bytes.subarray(13, 45)) : null,
  };
}

function decodeMintSnapshot(address, owner, data) {
  if (!isTokenProgram(owner)) return null;
  const kind = classifyTokenAccount(owner, data);
  if (kind.kind !== "mint") return null;
  const mint = decodeMintBase(address, owner, data);
  const extension_authorities = {};
  if (owner === TOKEN_2022_PROGRAM && kind.extensions) {
    for (const ext of parseTlvExtensions(data)) {
      const fields = EXTENSION_AUTHORITY_FIELDS[ext.type];
      if (!fields || ext.truncated) continue;
      for (const field of fields) {
        if (field in ext) extension_authorities[ext.name + "." + field] = ext[field];
      }
    }
  }
  return {
    closed: false,
    mint_authority: mint.mint_authority,
    freeze_authority: mint.freeze_authority,
    supply: mint.supply_raw,
    decimals: mint.decimals,
    extension_authorities,
  };
}

// Fetches the current state of every registry entry. Throws if any RPC call fails,
// so a partial read never replaces the stored snapshot.
export async function fetchRegistryState(rpcUrls, fetchImpl = fetch) {
  const programs = {};
  const mints = {};
  let slot = null;
  let rpcCalls = 0;
  const noteSlot = (result) => {
    const s = result && result.context ? result.context.slot : null;
    if (s != null && (slot == null || s > slot)) slot = s;
  };

  for (const batch of chunks(WATCH_PROGRAMS, ACCOUNTS_PER_CALL)) {
    const result = await rpcCall(
      rpcUrls,
      "getMultipleAccounts",
      [
        batch.map((p) => p.programdata),
        {
          encoding: "base64",
          commitment: "finalized",
          dataSlice: { offset: 0, length: PROGRAMDATA_HEADER_LEN },
        },
      ],
      fetchImpl
    );
    rpcCalls++;
    noteSlot(result);
    const values = (result && result.value) || [];
    if (values.length !== batch.length) throw new Error("Solana RPC returned an unexpected account count");
    batch.forEach((entry, i) => {
      const value = values[i];
      if (!value) {
        programs[entry.address] = { closed: true };
        return;
      }
      if (value.owner !== BPF_UPGRADEABLE_LOADER) {
        throw new Error("ProgramData account " + entry.programdata + " has unexpected owner " + value.owner);
      }
      const header = decodeProgramDataHeader(accountData(value));
      if (!header) throw new Error("ProgramData account " + entry.programdata + " has an invalid header");
      programs[entry.address] = { closed: false, ...header };
    });
  }

  for (const batch of chunks(WATCH_MINTS, ACCOUNTS_PER_CALL)) {
    const result = await rpcCall(
      rpcUrls,
      "getMultipleAccounts",
      [batch.map((m) => m.address), { encoding: "base64", commitment: "finalized" }],
      fetchImpl
    );
    rpcCalls++;
    noteSlot(result);
    const values = (result && result.value) || [];
    if (values.length !== batch.length) throw new Error("Solana RPC returned an unexpected account count");
    batch.forEach((entry, i) => {
      const value = values[i];
      if (!value) {
        mints[entry.address] = { closed: true };
        return;
      }
      const decoded = decodeMintSnapshot(entry.address, value.owner, accountData(value));
      if (!decoded) throw new Error("Mint account " + entry.address + " could not be decoded");
      mints[entry.address] = decoded;
    });
  }

  return { programs, mints, slot, rpcCalls };
}

function programView(entry) {
  return { deployed_slot: entry.deployed_slot ?? null, upgrade_authority: entry.upgrade_authority ?? null };
}

function programChanges(before, after) {
  const changes = [];
  if (after.closed) {
    if (!before.closed) changes.push({ type: "program_closed", before: programView(before), after: null });
    return changes;
  }
  // A closed ProgramData account keeps its last known slot and authority, so a redeploy is still compared.
  if (before.deployed_slot !== undefined && before.deployed_slot !== after.deployed_slot) {
    changes.push({
      type: "program_upgraded",
      before: { deployed_slot: before.deployed_slot },
      after: { deployed_slot: after.deployed_slot },
    });
  }
  const beforeAuthority = before.upgrade_authority ?? null;
  if (beforeAuthority !== after.upgrade_authority) {
    changes.push({
      type: after.upgrade_authority === null ? "program_frozen" : "upgrade_authority_changed",
      before: { upgrade_authority: beforeAuthority },
      after: { upgrade_authority: after.upgrade_authority },
    });
  }
  return changes;
}

function mintChanges(before, after) {
  const changes = [];
  // A mint first seen while its account was missing has no recorded authorities to compare.
  if (after.closed || !("mint_authority" in before)) return changes;
  for (const [field, changed, revoked] of [
    ["mint_authority", "mint_authority_changed", "mint_authority_revoked"],
    ["freeze_authority", "freeze_authority_changed", "freeze_authority_revoked"],
  ]) {
    if (before[field] !== after[field]) {
      changes.push({
        type: after[field] === null ? revoked : changed,
        before: { [field]: before[field] },
        after: { [field]: after[field] },
      });
    }
  }
  const b = before.extension_authorities || {};
  const a = after.extension_authorities || {};
  const changedBefore = {};
  const changedAfter = {};
  let changed = false;
  for (const key of new Set([...Object.keys(b), ...Object.keys(a)])) {
    const bv = key in b ? b[key] : undefined;
    const av = key in a ? a[key] : undefined;
    if (bv !== av) {
      changed = true;
      changedBefore[key] = bv === undefined ? null : bv;
      changedAfter[key] = av === undefined ? null : av;
    }
  }
  if (changed) changes.push({ type: "extension_authority_changed", before: changedBefore, after: changedAfter });
  return changes;
}

// Keeps the last known fields of a closed account so later comparisons have a reference.
function keepLastKnown(before, after) {
  if (after.closed && before) return { ...before, closed: true };
  return after;
}

// Compares the stored snapshot with the current state. Entries missing from the stored
// snapshot (first run, or newly added to the registry) are recorded without a change.
export function diffSnapshots(previous, current, meta) {
  const changes = [];
  const next = { programs: {}, mints: {} };
  const groups = [
    ["programs", WATCH_PROGRAMS, programChanges],
    ["mints", WATCH_MINTS, mintChanges],
  ];
  for (const [group, registry, compare] of groups) {
    for (const entry of registry) {
      const after = current[group][entry.address];
      const before = previous ? previous[group]?.[entry.address] : undefined;
      next[group][entry.address] = keepLastKnown(before, after);
      if (!before) continue;
      for (const change of compare(before, after)) {
        changes.push({
          kind: group === "programs" ? "program" : "mint",
          address: entry.address,
          name: entry.name,
          detected_at: meta.checked_at,
          slot: meta.slot,
          ...change,
        });
      }
    }
  }
  return { changes, next };
}

async function readJson(kv, key) {
  const text = await kv.get(key);
  return text ? JSON.parse(text) : null;
}

export async function runUpgradeWatch(env, options = {}) {
  const kv = env && env.WATCH;
  if (!kv) throw new Error("KV binding WATCH is not configured");
  const now = options.now || new Date();
  const checked_at = now.toISOString();
  const current = await fetchRegistryState(options.rpcUrls, options.fetchImpl || fetch);
  const previous = await readJson(kv, STATE_KEY);
  const { changes, next } = diffSnapshots(previous, current, { checked_at, slot: current.slot });

  const state = {
    version: 1,
    baseline_at: previous ? previous.baseline_at : checked_at,
    checked_at,
    checked_slot: current.slot,
    programs: next.programs,
    mints: next.mints,
  };
  let writes = 0;
  if (changes.length) {
    const log = (await readJson(kv, CHANGES_KEY)) || { version: 1, changes: [] };
    const merged = [...changes.reverse(), ...log.changes].slice(0, MAX_CHANGES);
    await kv.put(CHANGES_KEY, JSON.stringify({ version: 1, changes: merged }));
    writes++;
  }
  await kv.put(STATE_KEY, JSON.stringify(state));
  writes++;
  return {
    baseline: !previous,
    checked_at,
    slot: current.slot,
    programs: Object.keys(next.programs).length,
    mints: Object.keys(next.mints).length,
    changes: changes.length,
    rpcCalls: current.rpcCalls,
    kvWrites: writes,
  };
}

export async function loadWatchData(env) {
  const kv = env && env.WATCH;
  if (!kv) return { state: null, changes: [] };
  const [state, log] = await Promise.all([readJson(kv, STATE_KEY), readJson(kv, CHANGES_KEY)]);
  return { state, changes: log ? log.changes : [] };
}

const registryNames = new Map([
  ...WATCH_PROGRAMS.map((p) => ["program:" + p.address, p]),
  ...WATCH_MINTS.map((m) => ["mint:" + m.address, m]),
]);

export function changesResponseBody(data, limit) {
  const state = data.state;
  const changes = data.changes.slice(0, limit).map((c) => ({
    ...c,
    label: CHANGE_LABELS[c.type] || c.type,
    symbol: registryNames.get(c.kind + ":" + c.address)?.symbol ?? undefined,
    report_url: "https://rootsvm.com/" + c.kind + "/" + c.address,
  }));
  return {
    schema_version: "1",
    cluster: "mainnet",
    baseline_at: state ? state.baseline_at : null,
    checked_at: state ? state.checked_at : null,
    checked_slot: state ? state.checked_slot : null,
    watched: {
      programs: state ? Object.keys(state.programs).length : 0,
      mints: state ? Object.keys(state.mints).length : 0,
    },
    count: changes.length,
    changes,
  };
}

function xmlEscape(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function describeValue(value) {
  if (value === null || value === undefined) return "none";
  if (typeof value === "object") {
    return Object.entries(value)
      .map(([k, v]) => k + ": " + describeValue(v))
      .join(", ");
  }
  return String(value);
}

export function changeSummary(change) {
  const label = CHANGE_LABELS[change.type] || change.type;
  if (change.type === "program_closed") return label;
  return label + ": " + describeValue(change.before) + " -> " + describeValue(change.after);
}

export function changesRss(data) {
  const items = data.changes.slice(0, 100).map((c) => {
    const title = (CHANGE_LABELS[c.type] || c.type) + ": " + c.name;
    const link = "https://rootsvm.com/" + c.kind + "/" + c.address;
    const guid = [c.detected_at, c.address, c.type].join("/");
    return [
      "    <item>",
      "      <title>" + xmlEscape(title) + "</title>",
      "      <link>" + xmlEscape(link) + "</link>",
      "      <guid isPermaLink=\"false\">" + xmlEscape(guid) + "</guid>",
      "      <pubDate>" + new Date(c.detected_at).toUTCString() + "</pubDate>",
      "      <description>" + xmlEscape(changeSummary(c) + " (" + c.address + ")") + "</description>",
      "    </item>",
    ].join("\n");
  });
  const lastBuild = data.state ? new Date(data.state.checked_at).toUTCString() : null;
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">',
    "  <channel>",
    "    <title>RootSVM registry changes</title>",
    "    <link>https://rootsvm.com/changes</link>",
    "    <description>Program upgrades, upgrade authority changes, and token mint authority changes in the RootSVM mainnet registry.</description>",
    "    <language>en-us</language>",
    '    <atom:link href="https://rootsvm.com/changes.xml" rel="self" type="application/rss+xml"/>',
    ...(lastBuild ? ["    <lastBuildDate>" + lastBuild + "</lastBuildDate>"] : []),
    ...items,
    "  </channel>",
    "</rss>",
    "",
  ].join("\n");
}
