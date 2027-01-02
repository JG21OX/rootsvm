// RootSVM Cloudflare Worker — live Solana mainnet and devnet program and mint auditor, and SPA router.

import {
  analyzeElf,
  base58Decode,
  base58Encode,
  decodeBase64,
  classifyPostQuantum,
  classifyUpgradeAuthorityPosture,
  isOnCurveAddress,
  labelAuthorityController,
  matchDigest,
  normalizeHex,
} from "../site/sbpf.js";
import {
  ACCOUNT_LEN,
  METAPLEX_METADATA_PROGRAM,
  NATIVE_SOL_MINT,
  applyNativeSolSupply,
  assessMintPostQuantum,
  classifyTokenAccount,
  decodeMetaplexMetadata,
  decodeMintBase,
  isTokenProgram,
  metaplexMetadataPda,
  parseTlvExtensions,
  tokenProgramName,
} from "./mint.js";
import { agentResponse, isAgentPath, withAgentCors } from "./agents.js";
import { changesRss, loadWatchData, runUpgradeWatch } from "./watch.js";
import {
  DEFAULT_LEAN_API_URL,
  buildProofChain,
  fetchLeanProofsForProgram,
} from "./proof-chain.js";

const DEFAULT_RPC_URLS = [
  "https://solana-rpc.publicnode.com",
  "https://api.mainnet-beta.solana.com",
];

const DEFAULT_DEVNET_RPC_URLS = [
  "https://api.devnet.solana.com",
  "https://solana-devnet-rpc.publicnode.com",
];

export const CLUSTERS = ["mainnet", "devnet"];

function httpUrlOrNull(value) {
  if (value == null) return null;
  const s = String(value).trim();
  if (!/^https?:\/\//i.test(s)) return null;
  try {
    const u = new URL(s);
    return u.protocol === "http:" || u.protocol === "https:" ? s : null;
  } catch {
    return null;
  }
}

// Derives the Helius Devnet RPC URL from a Helius Mainnet RPC URL, preserving the query string (API key).
export function deriveHeliusDevnetUrl(mainnetUrl) {
  const valid = httpUrlOrNull(mainnetUrl);
  if (!valid) return null;
  const u = new URL(valid);
  if (u.protocol !== "https:" || u.hostname.toLowerCase() !== "mainnet.helius-rpc.com") return null;
  u.hostname = "devnet.helius-rpc.com";
  return u.toString();
}

export function resolveRpcUrls(env, cluster = "mainnet") {
  const urls = [];
  const push = (value) => {
    const u = httpUrlOrNull(value);
    if (u && !urls.includes(u)) urls.push(u);
  };
  if (cluster === "devnet") {
    push(env && env.SOLANA_DEVNET_RPC_URL);
    const derived = deriveHeliusDevnetUrl(env && env.SOLANA_RPC_URL);
    if (derived) push(derived);
    for (const u of DEFAULT_DEVNET_RPC_URLS) push(u);
    return urls;
  }
  push(env && env.SOLANA_RPC_URL);
  for (const u of DEFAULT_RPC_URLS) push(u);
  return urls;
}

// Returns "mainnet" when the parameter is absent or empty, "mainnet" or "devnet" for those values, or null when invalid.
export function parseCluster(raw) {
  if (raw == null) return "mainnet";
  const s = String(raw).trim().toLowerCase();
  if (s === "") return "mainnet";
  return CLUSTERS.includes(s) ? s : null;
}

function clusterLabel(cluster) {
  return cluster === "devnet" ? "devnet" : "mainnet";
}

const DEVNET_VERIFIED_BUILD = {
  status: "not_applicable",
  source: null,
  matched_digest: null,
  published_hash: null,
  repo_url: null,
  commit: null,
  note: "OtterSec Verified Builds indexes Solana Mainnet only.",
};
const DEFAULT_OSEC_URL = "https://verify.osec.io";

const BPF_UPGRADEABLE_LOADER = "BPFLoaderUpgradeab1e11111111111111111111111";
const BPF_LOADER_V2 = "BPFLoader2111111111111111111111111111111111";
const BPF_LOADER_V1 = "BPFLoader1111111111111111111111111111111111";
export const LOADER_V4 = "LoaderV411111111111111111111111111111111111";
const NATIVE_LOADER = "NativeLoader1111111111111111111111111111111";

// The site calls /api/audit same-origin. Only /api/v1/* and /mcp send CORS headers.
function jsonResponse(body, status = 200, cacheSeconds = 0) {
  const headers = {
    "Content-Type": "application/json; charset=utf-8",
  };
  if (cacheSeconds > 0) {
    headers["Cache-Control"] = "public, max-age=" + cacheSeconds;
  } else {
    headers["Cache-Control"] = "no-store";
  }
  return new Response(JSON.stringify(body), { status, headers });
}

async function rpcGetAccountInfo(rpcUrls, pubkey) {
  const list = Array.isArray(rpcUrls) ? rpcUrls : [rpcUrls];
  let lastErr = null;
  for (const rpcUrl of list) {
    try {
      const resp = await fetch(rpcUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "getAccountInfo",
          params: [pubkey, { encoding: "base64", commitment: "finalized" }],
        }),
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
      const result = payload.result || {};
      return {
        slot: result.context ? result.context.slot : null,
        value: result.value || null,
      };
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error("All Solana RPC endpoints failed");
}

const NATIVE_SUPPLY_CACHE = new Map();
const NATIVE_SUPPLY_TTL_MS = 5 * 60 * 1000;
const RPC_GET_SUPPLY_TIMEOUT_MS = 8000;

async function rpcGetSupply(rpcUrls, cluster = "mainnet") {
  const urls = Array.isArray(rpcUrls) ? rpcUrls : [rpcUrls];
  const cacheKey = String(cluster || "mainnet") + "|" + String(urls[0] || "");
  const cached = NATIVE_SUPPLY_CACHE.get(cacheKey);
  if (cached && Date.now() - cached.at < NATIVE_SUPPLY_TTL_MS) {
    return cached.value;
  }
  let lastErr = null;
  for (const rpcUrl of urls) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), RPC_GET_SUPPLY_TIMEOUT_MS);
    try {
      const resp = await fetch(rpcUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "getSupply",
          params: [{ excludeNonCirculatingAccountsList: true, commitment: "finalized" }],
        }),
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
      const result = payload.result || {};
      const val = result.value || null;
      if (!val || val.total == null) {
        lastErr = new Error("Solana RPC getSupply returned empty value");
        continue;
      }
      const entry = {
        slot: result.context ? result.context.slot : null,
        total: val.total,
        circulating: val.circulating ?? null,
        nonCirculating: val.nonCirculating ?? null,
      };
      NATIVE_SUPPLY_CACHE.set(cacheKey, { at: Date.now(), value: entry });
      return entry;
    } catch (err) {
      lastErr = err;
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastErr || new Error("All Solana RPC endpoints failed");
}

async function fetchOsecStatus(osecBase, programId) {
  const url = osecBase.replace(/\/+$/, "") + "/status/" + encodeURIComponent(programId);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const resp = await fetch(url, {
      headers: { Accept: "application/json" },
      signal: controller.signal,
    });
    if (!resp.ok) {
      return { ok: false, error: url + " returned HTTP " + resp.status, api_url: osecBase };
    }
    const data = await resp.json();
    return { ok: true, data, api_url: osecBase };
  } catch (err) {
    return { ok: false, error: "OtterSec lookup failed: " + String(err.message || err), api_url: osecBase };
  } finally {
    clearTimeout(timer);
  }
}

export function safeHttpsUrl(raw) {
  if (typeof raw !== "string") return null;
  const value = raw.trim();
  if (!/^https:\/\//i.test(value)) return null;
  try {
    const u = new URL(value);
    if (u.username || u.password) return null;
    return u.protocol === "https:" ? u.href : null;
  } catch {
    return null;
  }
}

function cleanOptionalHex(val) {
  if (typeof val !== "string") return null;
  return normalizeHex(val);
}

function evaluateVerifiedBuild(osecResult, liveDigests) {
  if (!osecResult.ok) {
    return {
      status: "unavailable",
      source: null,
      matched_digest: null,
      published_hash: null,
      repo_url: null,
      commit: null,
      note: osecResult.error,
      osec: { api_url: osecResult.api_url, is_verified: false },
    };
  }

  const d = osecResult.data || {};
  const isVerified = Boolean(d.is_verified);
  const onChainHash = cleanOptionalHex(d.on_chain_hash);
  const execHash = cleanOptionalHex(d.executable_hash);
  const repoUrl = safeHttpsUrl(d.repo_url);
  const commit = typeof d.commit === "string" && d.commit.trim() ? d.commit.trim() : null;
  const toolchain = [d.toolchain, d.compiler, d.docker_image, d.base_image, d.image, d.solana_version].find(
    (v) => typeof v === "string" && v.trim()
  )?.trim() || null;

  const osec = {
    api_url: osecResult.api_url,
    is_verified: isVerified,
    on_chain_hash: onChainHash,
    executable_hash: execHash,
    on_chain_hash_matches: onChainHash ? matchDigest(onChainHash, liveDigests) : null,
    repo_url: repoUrl,
    commit,
    toolchain,
    last_verified_at: d.last_verified_at || null,
  };

  if (!isVerified) {
    return {
      status: "unverified",
      source: null,
      matched_digest: null,
      published_hash: null,
      repo_url: repoUrl,
      commit,
      note: "No OtterSec solana-verify verified build published for this program.",
      osec,
    };
  }

  const candidate = execHash || onChainHash;
  if (!candidate) {
    return {
      status: "unverified",
      source: "ottersec_solana_verify",
      matched_digest: null,
      published_hash: null,
      repo_url: repoUrl,
      commit,
      note: "OtterSec record is missing a valid 64-hex build hash.",
      osec,
    };
  }

  const matched = matchDigest(candidate, liveDigests);
  if (matched) {
    return {
      status: "match",
      source: "ottersec_solana_verify",
      matched_digest: matched,
      published_hash: candidate,
      repo_url: repoUrl,
      commit,
      note: "OtterSec verified-build hash matches live on-chain ProgramData (" + matched + ").",
      osec,
    };
  }

  return {
    status: "mismatch",
    source: "ottersec_solana_verify",
    matched_digest: null,
    published_hash: candidate,
    repo_url: repoUrl,
    commit,
    note: "OtterSec verified-build hash differs from live on-chain ProgramData digests.",
    osec,
  };
}

function readU64LE(bytes, offset) {
  const view = new DataView(bytes.buffer, bytes.byteOffset + offset, 8);
  const lo = view.getUint32(0, true);
  const hi = view.getUint32(4, true);
  return hi * 4294967296 + lo;
}


function accountBytes(value) {
  const dataField = value && value.data;
  return Array.isArray(dataField) && dataField[0] ? decodeBase64(dataField[0]) : new Uint8Array(0);
}

/**
 * Parses a Solana Loader v4 program account.
 * Header layout (48 bytes):
 *   0..8:   slot (u64 LE)
 *   8..40:  authority (32-byte Pubkey)
 *   40..48: status (u64 LE: 0 = Retracted, 1 = Deployed, 2 = Finalized)
 *   48..:   ELF bytes
 */
export function parseLoaderV4Account(rawBytes) {
  if (!rawBytes || rawBytes.length < 48) {
    throw new Error("Loader v4 program account is shorter than the 48-byte header.");
  }
  const slot = readU64LE(rawBytes, 0);
  const authorityPubkey = base58Encode(rawBytes.subarray(8, 40));
  const statusNum = readU64LE(rawBytes, 40);
  const statusName =
    statusNum === 0 ? "retracted" : statusNum === 1 ? "deployed" : statusNum === 2 ? "finalized" : "unknown";
  if (statusName === "unknown") {
    throw new Error("Loader v4 program account has unexpected status " + statusNum + ".");
  }
  const elfRegion = rawBytes.subarray(48);
  let upgradeAuthority;
  if (statusNum === 2) {
    upgradeAuthority = {
      status: "immutable",
      authority: null,
      loader_v4_status: "finalized",
      note: "Loader v4 program is finalized and permanently immutable.",
    };
  } else {
    const onCurve = isOnCurveAddress(authorityPubkey);
    upgradeAuthority = {
      status: "upgradeable",
      authority: authorityPubkey,
      loader_v4_status: statusName,
      key_kind: onCurve ? "on_curve_ed25519" : "off_curve_pda",
      key_kind_label: onCurve ? "On-curve Ed25519" : "Off-curve (PDA / multisig)",
      is_on_curve: onCurve,
    };
  }
  return { slot, status: statusName, upgradeAuthority, elfRegion };
}

/** Lightweight RPC owner lookup for an off-curve authority PDA. Never throws. */
async function resolveOffCurveController(rpcUrls, authorityAddress) {
  if (!authorityAddress || isOnCurveAddress(authorityAddress)) return null;
  try {
    const info = await rpcGetAccountInfo(rpcUrls, authorityAddress);
    if (!info || !info.value) {
      return labelAuthorityController(null, false);
    }
    return labelAuthorityController(info.value.owner || null, true);
  } catch {
    return null;
  }
}

/** Resolves the live upgrade authority posture of the mint's owning token program. Never throws. */
async function resolveTokenProgramSupplyChain(rpcUrls, tokenProgramId) {
  if (tokenProgramId === "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA") {
    return {
      upgrade_authority_posture: "immutable",
      upgrade_authority: { status: "immutable", authority: null, note: "Legacy BPF Loader v2 (immutable)." },
      note: "The SPL Token program is immutable (legacy BPF Loader v2) and imports no elliptic-curve syscalls.",
    };
  }
  try {
    const progInfo = await rpcGetAccountInfo(rpcUrls, tokenProgramId);
    if (!progInfo || !progInfo.value) return null;
    const owner = progInfo.value.owner;
    if (owner === BPF_LOADER_V2 || owner === BPF_LOADER_V1 || owner === NATIVE_LOADER) {
      return {
        upgrade_authority_posture: "immutable",
        upgrade_authority: { status: "immutable", authority: null },
        note: "The owning token program is immutable on this cluster.",
      };
    }
    if (owner !== BPF_UPGRADEABLE_LOADER) return null;
    const progBytes = accountBytes(progInfo.value);
    if (progBytes.length < 36) return null;
    const pdAddr = base58Encode(progBytes.subarray(4, 36));
    const pdInfo = await rpcGetAccountInfo(rpcUrls, pdAddr);
    if (!pdInfo || !pdInfo.value) return null;
    const pdBytes = accountBytes(pdInfo.value);
    if (pdBytes.length < 45) return null;
    const opt = pdBytes[12];
    if (opt === 0) {
      return {
        upgrade_authority_posture: "immutable",
        upgrade_authority: { status: "immutable", authority: null, programdata: pdAddr },
        note: "Token-2022 is immutable on this cluster (ProgramData option byte 0), though its bytecode still imports sol_curve_group_op for confidential transfer proofs.",
      };
    }
    if (opt === 1) {
      const auth = base58Encode(pdBytes.subarray(13, 45));
      const onCurve = isOnCurveAddress(auth);
      const controller = onCurve ? null : await resolveOffCurveController(rpcUrls, auth);
      const posture = onCurve ? "ed25519_upgradeable" : "pda_or_off_curve_authority";
      const ctrlLabel = controller && controller.label ? " (" + controller.label + ")" : "";
      const note = onCurve
        ? "Token-2022 is upgradeable via BPF Loader Upgradeable by an on-curve Ed25519 upgrade authority (" + auth + ") and imports sol_curve_group_op for confidential transfer proofs."
        : "Token-2022 is upgradeable via BPF Loader Upgradeable by an off-curve authority " + auth + ctrlLabel + " and imports sol_curve_group_op for confidential transfer proofs.";
      return {
        upgrade_authority_posture: posture,
        upgrade_authority: {
          status: "upgradeable",
          authority: auth,
          programdata: pdAddr,
          key_kind: onCurve ? "on_curve_ed25519" : "off_curve_pda",
          key_kind_label: onCurve ? "On-curve Ed25519" : "Off-curve (PDA / multisig)",
          is_on_curve: onCurve,
          controller,
        },
        note,
      };
    }
  } catch {
    return null;
  }
  return null;
}

async function auditMintLive(address, owner, info, rpcUrls, osecPromise, cluster = "mainnet") {
  await osecPromise.catch(() => {});
  const data = accountBytes(info.value);
  const programName = tokenProgramName(owner);
  const cls = classifyTokenAccount(owner, data);

  if (cls.kind === "token_account") {
    return {
      status: 400,
      body: {
        error:
          "Account " + address + " is " + (programName === "SPL Token" ? "an " : "a ") + programName + " token account, not a mint. Audit its mint " + cls.mint + " instead.",
        kind: "token_account",
        cluster,
        address,
        account: address,
        token_program: programName,
        token_program_id: owner,
        mint: cls.mint,
        token_account_owner: cls.owner_address,
        data_length: data.length,
      },
    };
  }
  if (cls.kind !== "mint") {
    return {
      status: 422,
      body: {
        error:
          "Account " + address + " is owned by the " + programName + " program but is " +
          (cls.kind === "multisig" ? "a multisig account" : "neither a mint nor a token account") +
          " (" + data.length + " bytes).",
        kind: cls.kind === "multisig" ? "multisig" : "token_other",
        cluster,
        address,
        owner,
        data_length: data.length,
      },
    };
  }

  let mint;
  try {
    mint = decodeMintBase(address, owner, data);
  } catch (err) {
    return { status: 422, body: { error: "Mint decode failed: " + String(err.message || err), kind: "mint", cluster, address } };
  }

  const extensions =
    owner === "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb" && data.length > ACCOUNT_LEN && data[165] === 1
      ? parseTlvExtensions(data)
      : [];

  let metadata = null;
  let metadataNote = null;
  const pda = await metaplexMetadataPda(address);
  try {
    const metaInfo = await rpcGetAccountInfo(rpcUrls, pda.address);
    if (metaInfo.value && metaInfo.value.owner === METAPLEX_METADATA_PROGRAM) {
      try {
        metadata = decodeMetaplexMetadata(pda.address, accountBytes(metaInfo.value));
        if (metadata.mint !== address) {
          metadataNote = "Metaplex metadata account " + pda.address + " references a different mint.";
          metadata = null;
        }
      } catch (err) {
        metadataNote = "Metaplex metadata account " + pda.address + " could not be decoded: " + String(err.message || err);
      }
    } else if (metaInfo.value) {
      metadataNote = "Account " + pda.address + " exists but is not owned by the Metaplex Token Metadata program.";
    } else {
      metadataNote = "No Metaplex Token Metadata account at " + pda.address + ".";
    }
  } catch (err) {
    metadataNote = "Metaplex metadata lookup failed: " + String(err.message || err);
  }

  const inline = extensions.find((e) => e.type === 19) || null;
  const name = inline && inline.token_name ? inline.token_name : metadata ? metadata.name : null;
  const symbol = inline && inline.token_symbol ? inline.token_symbol : metadata ? metadata.symbol : null;
  const uri = inline && inline.uri ? inline.uri : metadata ? metadata.uri : null;

  // Resolve controllers for unique off-curve authorities and the owning token program's upgrade posture.
  const preliminaryPq = assessMintPostQuantum(mint, extensions, metadata);
  const offCurveKeys = Array.from(
    new Set(preliminaryPq.active_authorities.filter((a) => !a.is_on_curve).map((a) => a.authority))
  ).slice(0, 6);
  const [controllerPairs, tokenProgramSupplyChain, nativeSupplyResult] = await Promise.all([
    Promise.all(offCurveKeys.map(async (k) => [k, await resolveOffCurveController(rpcUrls, k)])),
    resolveTokenProgramSupplyChain(rpcUrls, owner),
    address === NATIVE_SOL_MINT ? rpcGetSupply(rpcUrls, cluster).catch(() => null) : Promise.resolve(null),
  ]);
  const nativeSupplyFields = address === NATIVE_SOL_MINT ? applyNativeSolSupply(mint, nativeSupplyResult) : {};
  const controllers = {};
  for (const [k, ctrl] of controllerPairs) {
    if (ctrl) controllers[k] = ctrl;
  }

  return {
    status: 200,
    body: {
      kind: "mint",
      cluster,
      address,
      mint: address,
      rpc_slot: info.slot,
      lamports: info.value.lamports || 0,
      data_length: data.length,
      ...mint,
      ...nativeSupplyFields,
      name,
      symbol,
      uri,
      metadata_source: inline ? "token-2022" : metadata ? "metaplex" : null,
      extensions,
      extension_count: extensions.length,
      metaplex_metadata: metadata
        ? { ...metadata, pda_bump: pda.bump }
        : null,
      metaplex_metadata_address: pda.address,
      metadata_note: metadata ? null : metadataNote,
      post_quantum: assessMintPostQuantum(mint, extensions, metadata, {
        controllers,
        tokenProgramSupplyChain,
      }),
      audited_at: new Date().toISOString(),
    },
  };
}

export async function auditProgramLive(programId, env = {}, cluster = "mainnet") {
  cluster = cluster === "devnet" ? "devnet" : "mainnet";
  const trimmed = String(programId || "").trim();
  if (trimmed.length < 32 || trimmed.length > 44) {
    return {
      status: 400,
      body: { error: "Invalid Solana program address: expected 32 to 44 Base58 characters", cluster },
    };
  }
  let pubkeyBytes;
  try {
    pubkeyBytes = base58Decode(trimmed);
  } catch (err) {
    return { status: 400, body: { error: "Invalid Base58 Solana program address: " + err.message, cluster } };
  }
  if (pubkeyBytes.length !== 32) {
    return {
      status: 400,
      body: { error: "Invalid Solana program address: expected 32 decoded bytes, got " + pubkeyBytes.length, cluster },
    };
  }

  const rpcUrl = resolveRpcUrls(env, cluster);
  const osecUrl = env.OSEC_API_URL || DEFAULT_OSEC_URL;
  const leanUrl = env.LEAN_API_URL || DEFAULT_LEAN_API_URL;
  const isDevnet = cluster === "devnet";

  const [programInfo, osecPromise] = [
    await rpcGetAccountInfo(rpcUrl, trimmed),
    isDevnet ? Promise.resolve(null) : fetchOsecStatus(osecUrl, trimmed),
  ];

  if (!programInfo.value) {
    await osecPromise.catch(() => {});
    return {
      status: 404,
      body: { error: "Account not found on Solana " + clusterLabel(cluster) + ": " + trimmed, program_id: trimmed, cluster },
    };
  }

  const owner = programInfo.value.owner;
  const executable = Boolean(programInfo.value.executable);
  const lamports = programInfo.value.lamports || 0;
  const dataField = programInfo.value.data;
  const rawBytes = Array.isArray(dataField) && dataField[0] ? decodeBase64(dataField[0]) : new Uint8Array(0);

  if (owner === NATIVE_LOADER) {
    const [osecResult, leanProofs] = await Promise.all([
      osecPromise,
      fetchLeanProofsForProgram(trimmed, { leanBase: leanUrl, cluster }),
    ]);
    const nativeUpgradeAuthority = {
      status: "immutable",
      authority: null,
      note: "Native Solana runtime built-in program.",
    };
    const nativeVerifiedBuild = isDevnet ? { ...DEVNET_VERIFIED_BUILD } : {
      status: "unverified",
      source: null,
      matched_digest: null,
      published_hash: null,
      repo_url: null,
      commit: null,
      note: "Native built-in program has no ProgramData ELF account.",
      osec: osecResult.ok ? { api_url: osecResult.api_url, is_verified: Boolean(osecResult.data?.is_verified) } : null,
    };
    return {
      status: 200,
      body: {
        kind: "program",
        cluster,
        program_id: trimmed,
        rpc_slot: programInfo.slot,
        loader: owner,
        loader_kind: "native",
        executable,
        lamports,
        upgrade_authority: nativeUpgradeAuthority,
        programdata: null,
        last_deployed_slot: null,
        hashes: null,
        elf: null,
        post_quantum: null,
        verified_build: nativeVerifiedBuild,
        proof_chain: buildProofChain({
          programId: trimmed,
          cluster,
          upgradeAuthority: nativeUpgradeAuthority,
          verifiedBuild: nativeVerifiedBuild,
          leanProofs,
        }),
        audited_at: new Date().toISOString(),
      },
    };
  }

  if (isTokenProgram(owner)) {
    return auditMintLive(trimmed, owner, programInfo, rpcUrl, osecPromise, cluster);
  }

  if (!executable) {
    await osecPromise.catch(() => {});
    return {
      status: 422,
      body: {
        error: "Account is not an executable Solana program (owner: " + owner + ").",
        cluster,
        program_id: trimmed,
        owner,
        executable: false,
      },
    };
  }

  const leanPromise = fetchLeanProofsForProgram(trimmed, { leanBase: leanUrl, cluster });

  let loaderKind = "unknown";
  let programdataAddress = null;
  let lastDeployedSlot = null;
  let upgradeAuthority = null;
  let elfRegion = null;

  if (owner === BPF_UPGRADEABLE_LOADER) {
    loaderKind = "bpf_upgradeable";
    if (rawBytes.length < 36) {
      await osecPromise.catch(() => {});
      return { status: 422, body: { error: "Program account data is too short for BPF Loader Upgradeable." } };
    }
    const state = new DataView(rawBytes.buffer, rawBytes.byteOffset, 4).getUint32(0, true);
    if (state !== 2) {
      await osecPromise.catch(() => {});
      return { status: 422, body: { error: "Account is not a BPF Upgradeable Program state (found state " + state + ")." } };
    }
    programdataAddress = base58Encode(rawBytes.subarray(4, 36));
    const pdInfo = await rpcGetAccountInfo(rpcUrl, programdataAddress);
    if (!pdInfo.value) {
      await osecPromise.catch(() => {});
      return { status: 404, body: { error: "ProgramData account not found: " + programdataAddress } };
    }
    const pdDataField = pdInfo.value.data;
    const pdBytes = Array.isArray(pdDataField) && pdDataField[0] ? decodeBase64(pdDataField[0]) : new Uint8Array(0);
    if (pdBytes.length < 45) {
      await osecPromise.catch(() => {});
      return { status: 422, body: { error: "ProgramData account is shorter than the 45-byte header." } };
    }
    const pdState = new DataView(pdBytes.buffer, pdBytes.byteOffset, 4).getUint32(0, true);
    if (pdState !== 3) {
      await osecPromise.catch(() => {});
      return { status: 422, body: { error: "ProgramData account has unexpected state " + pdState + "." } };
    }
    lastDeployedSlot = readU64LE(pdBytes, 4);
    const optionByte = pdBytes[12];
    const authorityPubkey = base58Encode(pdBytes.subarray(13, 45));
    const hasLeftoverBytes = pdBytes.subarray(13, 45).some((b) => b !== 0);
    if (optionByte === 0) {
      upgradeAuthority = {
        status: "immutable",
        authority: null,
        leftover_authority_bytes: hasLeftoverBytes ? authorityPubkey : null,
      };
    } else if (optionByte === 1) {
      const onCurve = isOnCurveAddress(authorityPubkey);
      const controller = onCurve ? null : await resolveOffCurveController(rpcUrl, authorityPubkey);
      upgradeAuthority = {
        status: "upgradeable",
        authority: authorityPubkey,
        key_kind: onCurve ? "on_curve_ed25519" : "off_curve_pda",
        key_kind_label: onCurve ? "On-curve Ed25519" : "Off-curve (PDA / multisig)",
        is_on_curve: onCurve,
        controller,
      };
    } else {
      upgradeAuthority = {
        status: "unknown",
        authority: null,
        option_byte: optionByte,
      };
    }
    elfRegion = pdBytes.subarray(45);
  } else if (owner === LOADER_V4) {
    loaderKind = "loader_v4";
    let parsedV4;
    try {
      parsedV4 = parseLoaderV4Account(rawBytes);
    } catch (err) {
      await osecPromise.catch(() => {});
      return { status: 422, body: { error: String(err.message || err), program_id: trimmed, owner } };
    }
    lastDeployedSlot = parsedV4.slot;
    upgradeAuthority = parsedV4.upgradeAuthority;
    if (upgradeAuthority.status === "upgradeable" && !upgradeAuthority.is_on_curve) {
      upgradeAuthority.controller = await resolveOffCurveController(rpcUrl, upgradeAuthority.authority);
    }
    elfRegion = parsedV4.elfRegion;
  } else if (owner === BPF_LOADER_V2 || owner === BPF_LOADER_V1) {
    loaderKind = owner === BPF_LOADER_V2 ? "bpf_loader_v2" : "bpf_loader_v1";
    upgradeAuthority = {
      status: "immutable",
      authority: null,
      note: "Legacy BPF loader programs are permanently immutable.",
    };
    elfRegion = rawBytes;
  } else {
    await osecPromise.catch(() => {});
    return {
      status: 422,
      body: {
        error: "Unsupported executable program loader: " + owner,
        program_id: trimmed,
        owner,
      },
    };
  }

  let elfAnalysis = null;
  let elfError = null;
  try {
    elfAnalysis = await analyzeElf(elfRegion, programdataAddress || trimmed);
  } catch (err) {
    elfError = String(err.message || err);
  }

  const liveDigests = elfAnalysis
    ? {
        padded_sha256: elfAnalysis.hashes.padded_sha256,
        stripped_sha256: elfAnalysis.hashes.stripped_sha256,
        elf_extent_sha256: elfAnalysis.elf_sha256,
      }
    : { padded_sha256: "", stripped_sha256: "", elf_extent_sha256: null };

  const postQuantum = elfAnalysis
    ? classifyPostQuantum(
        elfAnalysis.syscalls,
        classifyUpgradeAuthorityPosture(upgradeAuthority),
        elfRegion,
        elfAnalysis.post_quantum
      )
    : null;
  if (elfAnalysis) elfAnalysis.post_quantum = postQuantum;

  const [osecResult, leanProofs] = await Promise.all([osecPromise, leanPromise]);
  const verified_build = isDevnet ? { ...DEVNET_VERIFIED_BUILD } : evaluateVerifiedBuild(osecResult, liveDigests);
  const proof_chain = buildProofChain({
    programId: trimmed,
    cluster,
    upgradeAuthority,
    verifiedBuild: verified_build,
    leanProofs,
  });

  return {
    status: 200,
    body: {
      kind: "program",
      cluster,
      program_id: trimmed,
      rpc_slot: programInfo.slot,
      loader: owner,
      loader_kind: loaderKind,
      executable: true,
      lamports,
      upgrade_authority: upgradeAuthority,
      programdata: programdataAddress,
      last_deployed_slot: lastDeployedSlot,
      hashes: elfAnalysis
        ? {
            padded_sha256: elfAnalysis.hashes.padded_sha256,
            padded_len: elfAnalysis.hashes.padded_len,
            stripped_sha256: elfAnalysis.hashes.stripped_sha256,
            stripped_len: elfAnalysis.hashes.stripped_len,
            elf_extent_sha256: elfAnalysis.elf_sha256,
            elf_bytes: elfAnalysis.elf_bytes,
          }
        : null,
      elf: elfAnalysis,
      elf_error: elfError,
      post_quantum: postQuantum,
      verified_build,
      proof_chain,
      audited_at: new Date().toISOString(),
    },
  };
}


const CANONICAL_HOST = "rootsvm.com";

// Content Security Policy matched to the RootSVM site: same-origin scripts, styles,
// images, and fetches, plus WebAssembly compilation for rootsvm_wasm.wasm.
const CONTENT_SECURITY_POLICY = [
  "default-src 'self'",
  "base-uri 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "form-action 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self'",
  "img-src 'self'",
  "font-src 'self'",
  "connect-src 'self'",
  "worker-src 'self'",
  "manifest-src 'self'",
].join("; ");

const SECURITY_HEADERS = {
  "Content-Security-Policy": CONTENT_SECURITY_POLICY,
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
};

// Per-IP rate limit for /api/* requests: RATE_LIMIT_MAX requests per RATE_LIMIT_WINDOW_MS, per isolate.
// env.RATE_LIMIT_MAX overrides the default maximum when it is a positive integer.
export const RATE_LIMIT_MAX = 30;
export const RATE_LIMIT_WINDOW_MS = 60 * 1000;
const RATE_LIMIT_MAX_ENTRIES = 10000;

const rateLimitBuckets = new Map();
let rateLimitClock = () => Date.now();

// Test helpers: inject a clock and clear all per-IP counters.
export function setRateLimitClock(fn) {
  rateLimitClock = typeof fn === "function" ? fn : () => Date.now();
}

export function resetRateLimits() {
  rateLimitBuckets.clear();
}

export function rateLimitBucketCount() {
  return rateLimitBuckets.size;
}

function rateLimitMax(env) {
  const raw = env && env.RATE_LIMIT_MAX;
  if (raw == null || raw === "") return RATE_LIMIT_MAX;
  const n = Number(raw);
  return Number.isInteger(n) && n > 0 ? n : RATE_LIMIT_MAX;
}

export function clientIp(request) {
  const cf = request.headers.get("CF-Connecting-IP");
  if (cf && cf.trim()) return cf.trim();
  const xff = request.headers.get("X-Forwarded-For");
  if (xff) {
    const first = xff.split(",")[0].trim();
    if (first) return first;
  }
  return "unknown";
}

function pruneRateLimits(now) {
  for (const [key, bucket] of rateLimitBuckets) {
    if (now - bucket.start >= RATE_LIMIT_WINDOW_MS) rateLimitBuckets.delete(key);
  }
  // Bound memory even if many distinct IPs arrive inside one window: drop the oldest windows first.
  while (rateLimitBuckets.size > RATE_LIMIT_MAX_ENTRIES) {
    const oldest = rateLimitBuckets.keys().next().value;
    rateLimitBuckets.delete(oldest);
  }
}

// Fixed-window counter. Returns { allowed, limit, remaining, retryAfter }.
export function checkRateLimit(request, env) {
  const now = rateLimitClock();
  pruneRateLimits(now);
  const limit = rateLimitMax(env);
  const key = clientIp(request);
  let bucket = rateLimitBuckets.get(key);
  if (!bucket || now - bucket.start >= RATE_LIMIT_WINDOW_MS) {
    bucket = { start: now, count: 0 };
    rateLimitBuckets.delete(key);
    rateLimitBuckets.set(key, bucket);
  }
  const retryAfter = Math.max(1, Math.ceil((bucket.start + RATE_LIMIT_WINDOW_MS - now) / 1000));
  if (bucket.count >= limit) {
    return { allowed: false, limit, remaining: 0, retryAfter };
  }
  bucket.count += 1;
  return { allowed: true, limit, remaining: limit - bucket.count, retryAfter };
}

function rateLimitedResponse(info) {
  return new Response(JSON.stringify({ error: "Rate limit exceeded. Try again shortly." }), {
    status: 429,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Retry-After": String(info.retryAfter),
      "X-RateLimit-Limit": String(info.limit),
      "X-RateLimit-Remaining": "0",
    },
  });
}

function withRateLimitHeaders(response, info) {
  const headers = new Headers(response.headers);
  headers.set("X-RateLimit-Limit", String(info.limit));
  headers.set("X-RateLimit-Remaining", String(info.remaining));
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

// Edge cache for successful GET /api/audit responses. Tests may inject env.AUDIT_CACHE;
// Node has no global caches object, so the lookup is guarded.
function edgeCache(env) {
  if (env && env.AUDIT_CACHE) return env.AUDIT_CACHE;
  if (typeof caches !== "undefined" && caches && caches.default) return caches.default;
  return null;
}

// Canonical cache key: https://rootsvm.com/api/audit?address=<trimmed address>&cluster=<mainnet|devnet>.
// The program, address, and mint query aliases map to the same key, and the default cluster is mainnet.
export function auditCacheKey(url) {
  const cluster = parseCluster(url.searchParams.get("cluster"));
  if (!cluster) return null;
  const address = (
    url.searchParams.get("program") ||
    url.searchParams.get("address") ||
    url.searchParams.get("mint") ||
    ""
  ).trim();
  if (!address) return null;
  return new Request(
    "https://" + CANONICAL_HOST + "/api/audit?address=" + encodeURIComponent(address) + "&cluster=" + cluster,
    { method: "GET" }
  );
}

async function cachedAuditResponse(request, env, ctx, url) {
  const cache = request.method === "GET" ? edgeCache(env) : null;
  const key = cache ? auditCacheKey(url) : null;
  if (key) {
    try {
      const hit = await cache.match(key);
      if (hit && hit.status === 200) {
        const headers = new Headers(hit.headers);
        headers.set("X-RootSVM-Cache", "HIT");
        return new Response(hit.body, { status: 200, headers });
      }
    } catch {
      // Cache read failures fall through to a live audit.
    }
  }
  const response = await auditApiResponse(url, env);
  if (key && response.status === 200) {
    const headers = new Headers(response.headers);
    headers.set("X-RootSVM-Cache", "MISS");
    const fresh = new Response(response.body, { status: 200, headers });
    try {
      const put = Promise.resolve(cache.put(key, fresh.clone())).catch(() => {});
      if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(put);
      else await put;
    } catch {
      // Cache write failures never affect the response.
    }
    return fresh;
  }
  return response;
}

async function auditApiResponse(url, env) {
  const cluster = parseCluster(url.searchParams.get("cluster"));
  if (!cluster) {
    return jsonResponse(
      { error: "Invalid cluster parameter. Use cluster=mainnet (default) or cluster=devnet." },
      400
    );
  }
  const program = url.searchParams.get("program") || url.searchParams.get("address") || url.searchParams.get("mint") || "";
  if (!program.trim()) {
    return jsonResponse({ error: "Missing required query parameter: program", cluster }, 400);
  }
  try {
    const res = await auditProgramLive(program, env || {}, cluster);
    return jsonResponse({ cluster, ...res.body }, res.status, res.status === 200 ? 60 : 0);
  } catch (err) {
    return jsonResponse({ error: "Live audit failed: " + String(err.message || err), cluster }, 502);
  }
}

const HSTS_VALUE = "max-age=31536000; includeSubDomains";

function hostnameOf(url) {
  return url.hostname.toLowerCase().replace(/\.$/, "");
}

// Returns the canonical https://rootsvm.com URL when the request is http://rootsvm.com,
// http://www.rootsvm.com, https://www.rootsvm.com, or any *.workers.dev host (including
// version preview hosts). Other hosts (localhost, 127.0.0.1, and any other preview host)
// are left unchanged.
function canonicalRedirectLocation(requestUrl) {
  const url = new URL(requestUrl);
  const host = hostnameOf(url);
  if (host === "workers.dev" || host.endsWith(".workers.dev")) {
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    const dest = new URL(url.toString());
    dest.protocol = "https:";
    dest.hostname = CANONICAL_HOST;
    dest.port = "";
    return dest.toString();
  }
  const apex = host === CANONICAL_HOST;
  const www = host === "www." + CANONICAL_HOST;
  if (!apex && !www) return null;
  if (apex && url.protocol === "https:") return null;
  if (url.protocol !== "http:" && url.protocol !== "https:") return null;
  const dest = new URL(url.toString());
  dest.protocol = "https:";
  dest.hostname = CANONICAL_HOST;
  dest.port = "";
  return dest.toString();
}

function applySecurityHeaders(headers, requestUrl) {
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
    headers.set(name, value);
  }
  const url = new URL(requestUrl);
  if (url.protocol === "https:") {
    headers.set("Strict-Transport-Security", HSTS_VALUE);
  } else {
    headers.delete("Strict-Transport-Security");
  }
  return headers;
}

function withSecurityHeaders(response, requestUrl) {
  const headers = new Headers(response.headers);
  applySecurityHeaders(headers, requestUrl);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const SEO_ROUTE_RE = /^\/(program|mint)\/([^/]+)\/?$/;
const SEO_ADDRESS_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const SEO_CATALOG_PATHS = {
  program: "/data/scorecard.json",
  mint: "/data/mints.json",
};
const seoCatalogs = new Map();

// A route address is valid when it has 32 to 44 Base58 characters and decodes to exactly 32 bytes.
export function isValidRouteAddress(address) {
  if (typeof address !== "string" || !SEO_ADDRESS_RE.test(address)) return false;
  try {
    return base58Decode(address).length === 32;
  } catch {
    return false;
  }
}

function shortAddress(address) {
  return address.slice(0, 4) + "…" + address.slice(-4);
}

function cleanLabel(value) {
  return typeof value === "string" && value.trim() ? value.trim() : null;
}

function buildSeoCatalog(kind, data) {
  const catalog = new Map();
  if (kind === "program") {
    const reports = data && Array.isArray(data.reports) ? data.reports : [];
    for (const report of reports) {
      const programs = report && Array.isArray(report.programs) ? report.programs : [];
      for (const entry of programs) {
        const name = entry && cleanLabel(entry.name);
        if (entry && typeof entry.program === "string" && name && !catalog.has(entry.program)) {
          catalog.set(entry.program, { name });
        }
      }
    }
    return catalog;
  }
  const mints = data && Array.isArray(data.mints) ? data.mints : [];
  for (const entry of mints) {
    const name = entry && cleanLabel(entry.name);
    if (entry && typeof entry.address === "string" && name && !catalog.has(entry.address)) {
      catalog.set(entry.address, { name, symbol: cleanLabel(entry.symbol) });
    }
  }
  return catalog;
}

// Loads the program registry or token mint list from static assets once per isolate.
// A failed load is not cached, and the route falls back to address-only metadata.
async function loadSeoCatalog(kind, env, origin) {
  if (seoCatalogs.has(kind)) return seoCatalogs.get(kind);
  if (!env || !env.ASSETS || typeof env.ASSETS.fetch !== "function") return null;
  try {
    const response = await env.ASSETS.fetch(new Request(new URL(SEO_CATALOG_PATHS[kind], origin).toString()));
    if (!response || response.status !== 200) return null;
    const catalog = buildSeoCatalog(kind, await response.json());
    seoCatalogs.set(kind, catalog);
    return catalog;
  } catch {
    return null;
  }
}

export function seoMetadataForRoute(kind, address, entry) {
  if (kind === "program") {
    if (entry) {
      return {
        title: entry.name + " (" + shortAddress(address) + ") — Solana Program Audit | RootSVM",
        description:
          "Live on-chain audit of " + entry.name + " (" + address + ") on Solana: upgrade authority, loader, post-quantum readiness, and verification status on RootSVM.",
      };
    }
    return {
      title: "Program " + address + " — Solana Program Audit | RootSVM",
      description:
        "Live on-chain Solana program audit for " + address + ": upgrade authority, loader, executable status, and post-quantum readiness on RootSVM.",
    };
  }
  if (entry) {
    const label = entry.symbol ? entry.name + " (" + entry.symbol + ")" : entry.name;
    const detail = entry.symbol ? entry.name + " (" + entry.symbol + ", " + address + ")" : entry.name + " (" + address + ")";
    return {
      title: label + " — Solana Token Mint Audit | RootSVM",
      description:
        "Live on-chain Solana token mint audit for " + detail + ": mint and freeze authority, supply, Token-2022 extensions, and PQ readiness on RootSVM.",
    };
  }
  return {
    title: "Mint " + address + " — Solana Token Mint Audit | RootSVM",
    description:
      "Live on-chain Solana token mint audit for " + address + ": mint authority, freeze authority, supply, Token-2022 extensions, and PQ readiness on RootSVM.",
  };
}

function replaceTitle(html, title) {
  return html.replace(/<title>[\s\S]*?<\/title>/i, () => "<title>" + title + "</title>");
}

function replaceTagAttribute(html, tagPattern, attribute, value) {
  return html.replace(tagPattern, (tag) => {
    const attrRe = new RegExp("(\\s" + attribute + '=")[^"]*(")');
    return attrRe.test(tag) ? tag.replace(attrRe, (_m, before, after) => before + value + after) : tag;
  });
}

function replaceMetaContent(html, key, value) {
  const pattern = new RegExp('<meta\\s[^>]*(?:name|property)="' + key + '"[^>]*>', "i");
  return replaceTagAttribute(html, pattern, "content", value);
}

// Rewrites the title, description, canonical URL, and social metadata of index.html for a valid deep link.
export function applyRouteSeoMetadata(html, canonicalUrl, meta) {
  const title = escapeHtml(meta.title);
  const description = escapeHtml(meta.description);
  const canonical = escapeHtml(canonicalUrl);
  let out = replaceTitle(html, title);
  out = replaceMetaContent(out, "description", description);
  out = replaceTagAttribute(out, /<link\s[^>]*rel="canonical"[^>]*>/i, "href", canonical);
  out = replaceMetaContent(out, "og:url", canonical);
  out = replaceMetaContent(out, "og:title", title);
  out = replaceMetaContent(out, "og:description", description);
  out = replaceMetaContent(out, "twitter:title", title);
  out = replaceMetaContent(out, "twitter:description", description);
  return out;
}

// Marks index.html served for an invalid /program/ or /mint/ path as non-indexable.
export function applyNoindexMetadata(html) {
  const robots = '<meta name="robots" content="noindex, nofollow">';
  if (/<meta\s[^>]*name="robots"[^>]*>/i.test(html)) {
    return replaceTagAttribute(html, /<meta\s[^>]*name="robots"[^>]*>/i, "content", "noindex, nofollow");
  }
  if (/<link\s[^>]*rel="canonical"[^>]*>/i.test(html)) {
    return html.replace(/<link\s[^>]*rel="canonical"[^>]*>/i, (tag) => robots + "\n  " + tag);
  }
  return html.replace(/<\/head>/i, () => "  " + robots + "\n</head>");
}

function isHtmlResponse(response) {
  const type = response.headers.get("Content-Type") || "";
  return response.status === 200 && /^text\/html\b/i.test(type.trim());
}

function htmlResponse(source, html, method) {
  const headers = new Headers(source.headers);
  headers.delete("Content-Length");
  headers.delete("ETag");
  return new Response(method === "HEAD" ? null : html, {
    status: source.status,
    statusText: source.statusText,
    headers,
  });
}

async function fetchIndexHtml(request, env, url) {
  const headers = new Headers(request.headers);
  headers.delete("If-None-Match");
  headers.delete("If-Modified-Since");
  headers.delete("Range");
  return env.ASSETS.fetch(new Request(new URL("/", url.origin).toString(), { method: "GET", headers }));
}

async function seoRouteResponse(request, env, url, path) {
  const method = request.method;
  if (method !== "GET" && method !== "HEAD") return null;

  const match = path.match(SEO_ROUTE_RE);
  const address = match ? match[2] : null;
  if (!match || !isValidRouteAddress(address)) {
    const index = await fetchIndexHtml(request, env, url);
    if (!isHtmlResponse(index)) return env.ASSETS.fetch(request);
    return htmlResponse(index, applyNoindexMetadata(await index.text()), method);
  }

  const kind = match[1];
  const index = await fetchIndexHtml(request, env, url);
  if (!isHtmlResponse(index)) return index;
  const html = await index.text();
  const catalog = await loadSeoCatalog(kind, env, url.origin);
  const entry = catalog ? catalog.get(address) || null : null;
  const canonicalUrl = "https://" + CANONICAL_HOST + "/" + kind + "/" + address;
  return htmlResponse(index, applyRouteSeoMetadata(html, canonicalUrl, seoMetadataForRoute(kind, address, entry)), method);
}

async function routeRequest(request, env, ctx) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (path.startsWith("/api/") || path === "/mcp") {
    const info = checkRateLimit(request, env);
    if (!info.allowed) return rateLimitedResponse(info);
    const response = isAgentPath(path)
      ? await agentResponse(request, url, {
          isValidAddress: isValidRouteAddress,
          parseCluster,
          loadAudit: async (address, cluster) => {
            const auditUrl = new URL("/api/audit", "https://" + CANONICAL_HOST);
            auditUrl.searchParams.set("address", address);
            auditUrl.searchParams.set("cluster", cluster);
            const audit = await cachedAuditResponse(new Request(auditUrl), env, ctx, auditUrl);
            return {
              status: audit.status,
              body: await audit.json(),
              cache: audit.headers.get("X-RootSVM-Cache"),
            };
          },
          loadChanges: () => loadWatchData(env),
        })
      : await routeApiRequest(request, env, ctx, url, path);
    return withRateLimitHeaders(response, info);
  }

  if (path === "/changes.xml" && (request.method === "GET" || request.method === "HEAD")) {
    const rss = changesRss(await loadWatchData(env));
    return new Response(request.method === "HEAD" ? null : rss, {
      headers: { "Content-Type": "application/rss+xml; charset=utf-8", "Cache-Control": "public, max-age=300" },
    });
  }

  if (path === "/llms.txt" && (request.method === "GET" || request.method === "HEAD")) {
    const asset = await env.ASSETS.fetch(request);
    if (!asset.ok) return asset;
    const headers = new Headers(asset.headers);
    headers.set("Content-Type", "text/plain; charset=utf-8");
    return new Response(asset.body, { status: asset.status, statusText: asset.statusText, headers });
  }

  if (/^\/(program|mint)\//.test(path)) {
    const seoResponse = await seoRouteResponse(request, env, url, path);
    if (seoResponse) return seoResponse;
  }
  if (/^\/(program|mint)\/[1-9A-HJ-NP-Za-km-z]{32,44}\/?$/.test(path)) {
    const indexUrl = new URL("/", url.origin);
    return env.ASSETS.fetch(new Request(indexUrl.toString(), request));
  }

  return env.ASSETS.fetch(request);
}

async function routeApiRequest(request, env, ctx, url, path) {
  if (request.method !== "GET") {
    const response = jsonResponse({ error: "Method not allowed" }, 405);
    const headers = new Headers(response.headers);
    headers.set("Allow", "GET");
    return new Response(response.body, { status: 405, headers });
  }

  if (path === "/api/audit") {
    return cachedAuditResponse(request, env, ctx, url);
  }

  return env.ASSETS.fetch(request);
}

export default {
  async scheduled(controller, env, ctx) {
    ctx.waitUntil(
      runUpgradeWatch(env, { rpcUrls: resolveRpcUrls(env, "mainnet") }).then(
        (result) => console.log("upgrade watch", JSON.stringify(result)),
        (err) => console.error("upgrade watch failed: " + String(err.message || err))
      )
    );
  },

  async fetch(request, env, ctx) {
    const location = canonicalRedirectLocation(request.url);
    const response = location
      ? new Response(null, {
          status: 301,
          headers: { Location: location },
        })
      : await routeRequest(request, env, ctx);
    return withSecurityHeaders(
      withAgentCors(response, new URL(request.url).pathname),
      request.url
    );
  },
};
