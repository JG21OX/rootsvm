// RootSVM mint verification — SPL Token and Token-2022 mint decoding, Token-2022 TLV extensions,
// Metaplex Token Metadata PDA derivation and decoding, and post-quantum authority posture for mints.

import {
  base58Decode,
  base58Encode,
  isOnCurve,
  isOnCurveAddress,
  ZK_ELGAMAL_PROOF_PROGRAM,
} from "../site/sbpf.js";

export { isOnCurve, isOnCurveAddress };

export const SPL_TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
export const TOKEN_2022_PROGRAM = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
export const METAPLEX_METADATA_PROGRAM = "metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s";
export const NATIVE_SOL_MINT = "So11111111111111111111111111111111111111112";

export const MINT_LEN = 82;
export const ACCOUNT_LEN = 165;
export const ACCOUNT_TYPE_OFFSET = 165;
export const TLV_START = 166;

export const TOKEN_PROGRAM_POSTURE = {
  [SPL_TOKEN_PROGRAM]: {
    name: "SPL Token",
    registry_status: "pq_ready",
    upgrade_authority_posture: "immutable",
    upgrade_authority: { status: "immutable", authority: null },
    note: "The SPL Token program is immutable (legacy BPF Loader v2) and imports no elliptic-curve syscalls; it is classified pq_ready in the RootSVM Mainnet Program Registry.",
  },
  [TOKEN_2022_PROGRAM]: {
    name: "Token-2022",
    registry_status: "ecc_bytecode",
    upgrade_authority_posture: "pda_or_off_curve_authority",
    upgrade_authority: { status: "upgradeable", authority: null },
    note: "The Token-2022 program imports the elliptic-curve syscall sol_curve_group_op for its zero-knowledge (twisted ElGamal / Ristretto255) confidential transfer proofs via " + ZK_ELGAMAL_PROOF_PROGRAM + " and is upgradeable via BPF Loader Upgradeable by an off-curve authority; it is classified ecc_bytecode in the RootSVM Mainnet Program Registry.",
  },
};

export function isTokenProgram(owner) {
  return owner === SPL_TOKEN_PROGRAM || owner === TOKEN_2022_PROGRAM;
}

export function tokenProgramName(owner) {
  return owner === TOKEN_2022_PROGRAM ? "Token-2022" : owner === SPL_TOKEN_PROGRAM ? "SPL Token" : null;
}

function readU32LE(b, o) {
  return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
}

function readU16LE(b, o) {
  return b[o] | (b[o + 1] << 8);
}

export function readU64LEBig(b, o) {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(b[o + i]);
  return v;
}

function readI64LE(b, o) {
  const v = readU64LEBig(b, o);
  return v >= 1n << 63n ? v - (1n << 64n) : v;
}

function readI16LE(b, o) {
  const v = readU16LE(b, o);
  return v >= 0x8000 ? v - 0x10000 : v;
}

function isZero(b) {
  for (let i = 0; i < b.length; i++) if (b[i] !== 0) return false;
  return true;
}

function toHex(b) {
  let s = "";
  for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, "0");
  return s;
}

/** Formats a raw u64 amount with the given decimals, without floating point. */
export function formatUiAmount(raw, decimals) {
  let s = BigInt(raw).toString();
  const d = Number(decimals) || 0;
  if (d === 0) return s.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  while (s.length <= d) s = "0" + s;
  const whole = s.slice(0, s.length - d).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return whole + "." + s.slice(s.length - d);
}

function coptionAuthority(data, offset, field) {
  const option = readU32LE(data, offset);
  if (option === 0) return null;
  if (option === 1) return base58Encode(data.subarray(offset + 4, offset + 36));
  throw new Error("Invalid " + field + " option " + option + " in mint layout.");
}

/** Optional non-zero 32-byte key used by Token-2022 extensions (all zero = none). */
function optionalKey(data, offset) {
  const k = data.subarray(offset, offset + 32);
  return isZero(k) ? null : base58Encode(k);
}

export const EXTENSION_TYPES = {
  0: "Uninitialized",
  1: "TransferFeeConfig",
  2: "TransferFeeAmount",
  3: "MintCloseAuthority",
  4: "ConfidentialTransferMint",
  5: "ConfidentialTransferAccount",
  6: "DefaultAccountState",
  7: "ImmutableOwner",
  8: "MemoTransfer",
  9: "NonTransferable",
  10: "InterestBearingConfig",
  11: "CpiGuard",
  12: "PermanentDelegate",
  13: "NonTransferableAccount",
  14: "TransferHook",
  15: "TransferHookAccount",
  16: "ConfidentialTransferFeeConfig",
  17: "ConfidentialTransferFeeAmount",
  18: "MetadataPointer",
  19: "TokenMetadata",
  20: "GroupPointer",
  21: "TokenGroup",
  22: "GroupMemberPointer",
  23: "TokenGroupMember",
  24: "ConfidentialMintBurn",
  25: "ScaledUiAmount",
  26: "Pausable",
  27: "PausableAccount",
  28: "PermissionedBurn",
};

function readBorshString(data, cursor) {
  if (cursor.pos + 4 > data.length) throw new Error("truncated string length");
  const len = readU32LE(data, cursor.pos);
  cursor.pos += 4;
  if (cursor.pos + len > data.length) throw new Error("truncated string");
  const s = new TextDecoder("utf-8").decode(data.subarray(cursor.pos, cursor.pos + len)).replace(/\0+$/, "");
  cursor.pos += len;
  return s;
}

function decodeExtension(type, v) {
  switch (type) {
    case 1: {
      if (v.length < 108) return {};
      const fee = (o) => ({
        epoch: readU64LEBig(v, o).toString(),
        maximum_fee: readU64LEBig(v, o + 8).toString(),
        transfer_fee_basis_points: readU16LE(v, o + 16),
      });
      return {
        transfer_fee_config_authority: optionalKey(v, 0),
        withdraw_withheld_authority: optionalKey(v, 32),
        withheld_amount: readU64LEBig(v, 64).toString(),
        older_transfer_fee: fee(72),
        newer_transfer_fee: fee(90),
        transfer_fee_basis_points: readU16LE(v, 90 + 16),
      };
    }
    case 3:
      return v.length >= 32 ? { close_authority: optionalKey(v, 0) } : {};
    case 4:
      return v.length >= 65
        ? {
            authority: optionalKey(v, 0),
            auto_approve_new_accounts: v[32] !== 0,
            auditor_elgamal_pubkey: isZero(v.subarray(33, 65)) ? null : toHex(v.subarray(33, 65)),
          }
        : {};
    case 6: {
      if (v.length < 1) return {};
      const names = { 0: "Uninitialized", 1: "Initialized", 2: "Frozen" };
      return { state: v[0], state_name: names[v[0]] || "Unknown" };
    }
    case 10:
      return v.length >= 52
        ? {
            rate_authority: optionalKey(v, 0),
            initialization_timestamp: readI64LE(v, 32).toString(),
            pre_update_average_rate: readI16LE(v, 40),
            last_update_timestamp: readI64LE(v, 42).toString(),
            current_rate: readI16LE(v, 50),
          }
        : {};
    case 12:
      return v.length >= 32 ? { delegate: optionalKey(v, 0) } : {};
    case 14:
      return v.length >= 64 ? { authority: optionalKey(v, 0), program_id: optionalKey(v, 32) } : {};
    case 16:
      return v.length >= 65
        ? {
            authority: optionalKey(v, 0),
            withdraw_withheld_authority_elgamal_pubkey: toHex(v.subarray(32, 64)),
            harvest_to_mint_enabled: v[64] !== 0,
          }
        : {};
    case 18:
      return v.length >= 64 ? { authority: optionalKey(v, 0), metadata_address: optionalKey(v, 32) } : {};
    case 19: {
      if (v.length < 64) return {};
      const cursor = { pos: 64 };
      const out = { update_authority: optionalKey(v, 0), metadata_mint: base58Encode(v.subarray(32, 64)) };
      try {
        out.token_name = readBorshString(v, cursor);
        out.token_symbol = readBorshString(v, cursor);
        out.uri = readBorshString(v, cursor);
        const extra = [];
        if (cursor.pos + 4 <= v.length) {
          const n = readU32LE(v, cursor.pos);
          cursor.pos += 4;
          for (let i = 0; i < n && i < 256; i++) {
            const key = readBorshString(v, cursor);
            const value = readBorshString(v, cursor);
            extra.push({ key, value });
          }
        }
        out.additional_metadata = extra;
      } catch (err) {
        out.decode_error = String(err.message || err);
      }
      return out;
    }
    case 20:
      return v.length >= 64 ? { authority: optionalKey(v, 0), group_address: optionalKey(v, 32) } : {};
    case 22:
      return v.length >= 64 ? { authority: optionalKey(v, 0), member_address: optionalKey(v, 32) } : {};
    case 25: {
      if (v.length < 56) return {};
      const dv = new DataView(v.buffer, v.byteOffset, v.byteLength);
      return {
        authority: optionalKey(v, 0),
        multiplier: dv.getFloat64(32, true),
        new_multiplier_effective_timestamp: readI64LE(v, 40).toString(),
        new_multiplier: dv.getFloat64(48, true),
      };
    }
    case 26:
      return v.length >= 33 ? { authority: optionalKey(v, 0), paused: v[32] !== 0 } : {};
    default:
      return {};
  }
}

/** Parses Token-2022 TLV entries starting at offset 166. */
export function parseTlvExtensions(data) {
  const extensions = [];
  let o = TLV_START;
  while (o + 4 <= data.length) {
    const type = readU16LE(data, o);
    const len = readU16LE(data, o + 2);
    if (type === 0) break;
    if (o + 4 + len > data.length) {
      extensions.push({ type, name: EXTENSION_TYPES[type] || "Unknown(" + type + ")", length: len, truncated: true });
      break;
    }
    const value = data.subarray(o + 4, o + 4 + len);
    extensions.push({
      ...decodeExtension(type, value),
      type,
      name: EXTENSION_TYPES[type] || "Unknown(" + type + ")",
      length: len,
    });
    o += 4 + len;
  }
  return extensions;
}

/**
 * Classifies an account owned by SPL Token or Token-2022.
 * Returns { kind: "mint" } | { kind: "token_account", mint } | { kind: "multisig" } | { kind: "unknown" }.
 */
export function classifyTokenAccount(owner, data) {
  const t22 = owner === TOKEN_2022_PROGRAM;
  if (data.length === MINT_LEN) return { kind: "mint", extensions: false };
  if (data.length === ACCOUNT_LEN) {
    return { kind: "token_account", mint: base58Encode(data.subarray(0, 32)), owner_address: base58Encode(data.subarray(32, 64)) };
  }
  if (data.length === 355) return { kind: "multisig" };
  if (t22 && data.length > ACCOUNT_LEN) {
    const accountType = data[ACCOUNT_TYPE_OFFSET];
    if (accountType === 1) return { kind: "mint", extensions: true };
    if (accountType === 2) {
      return {
        kind: "token_account",
        mint: base58Encode(data.subarray(0, 32)),
        owner_address: base58Encode(data.subarray(32, 64)),
        extensions: true,
      };
    }
    return { kind: "unknown", account_type: accountType };
  }
  return { kind: "unknown" };
}

/** Decodes the base 82-byte SPL Mint layout. */
export function decodeMintBase(address, owner, data) {
  if (data.length < MINT_LEN) throw new Error("Mint account is shorter than the 82-byte SPL Mint layout.");
  const supply = readU64LEBig(data, 36);
  const decimals = data[44];
  return {
    mint: address,
    token_program: tokenProgramName(owner),
    token_program_id: owner,
    mint_authority: coptionAuthority(data, 0, "mint_authority"),
    supply_raw: supply.toString(),
    decimals,
    supply_ui: formatUiAmount(supply, decimals),
    is_initialized: data[45] !== 0,
    freeze_authority: coptionAuthority(data, 46, "freeze_authority"),
  };
}

/** Decodes a Metaplex Token Metadata account (Borsh MetadataV1 layout). */
export function decodeMetaplexMetadata(address, data) {
  if (data.length < 65) throw new Error("metadata account is truncated");
  if (data[0] !== 4) throw new Error("account key " + data[0] + ", expected MetadataV1 (4)");
  const cursor = { pos: 1 };
  const update_authority = base58Encode(data.subarray(cursor.pos, cursor.pos + 32));
  cursor.pos += 32;
  const mint = base58Encode(data.subarray(cursor.pos, cursor.pos + 32));
  cursor.pos += 32;
  const name = readBorshString(data, cursor);
  const symbol = readBorshString(data, cursor);
  const uri = readBorshString(data, cursor);
  if (cursor.pos + 2 > data.length) throw new Error("metadata account is truncated");
  const seller_fee_basis_points = readU16LE(data, cursor.pos);
  cursor.pos += 2;
  const creatorsOption = data[cursor.pos];
  cursor.pos += 1;
  if (creatorsOption === 1) {
    if (cursor.pos + 4 > data.length) throw new Error("metadata account is truncated");
    const n = readU32LE(data, cursor.pos);
    cursor.pos += 4 + n * 34;
  } else if (creatorsOption !== 0) {
    throw new Error("invalid creators option " + creatorsOption);
  }
  if (cursor.pos + 2 > data.length) throw new Error("metadata account is truncated");
  const primary_sale_happened = data[cursor.pos] !== 0;
  const is_mutable = data[cursor.pos + 1] !== 0;
  return {
    address,
    update_authority,
    mint,
    name,
    symbol,
    uri,
    seller_fee_basis_points,
    primary_sale_happened,
    is_mutable,
  };
}

/* ---------- Program-derived addresses ---------- */

async function sha256Bytes(parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const buf = new Uint8Array(total);
  let o = 0;
  for (const p of parts) {
    buf.set(p, o);
    o += p.length;
  }
  return new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
}

const PDA_MARKER = new TextEncoder().encode("ProgramDerivedAddress");

export async function findProgramAddress(seeds, programId) {
  const pid = typeof programId === "string" ? base58Decode(programId) : programId;
  for (let bump = 255; bump >= 0; bump--) {
    const hash = await sha256Bytes([...seeds, new Uint8Array([bump]), pid, PDA_MARKER]);
    if (!isOnCurve(hash)) return { address: base58Encode(hash), bump };
  }
  throw new Error("Unable to find a viable program address");
}

export async function metaplexMetadataPda(mint) {
  const mintBytes = typeof mint === "string" ? base58Decode(mint) : mint;
  return findProgramAddress(
    [new TextEncoder().encode("metadata"), base58Decode(METAPLEX_METADATA_PROGRAM), mintBytes],
    METAPLEX_METADATA_PROGRAM
  );
}

/* ---------- Post-quantum authority posture ---------- */

export function classifyAuthorityKey(address, controllers = null) {
  if (!address) return null;
  const onCurve = isOnCurveAddress(address);
  const controller = !onCurve && controllers && controllers[address] ? controllers[address] : null;
  return {
    key_kind: onCurve ? "on_curve_ed25519" : "off_curve_pda",
    key_kind_label: onCurve ? "On-curve Ed25519" : "Off-curve (PDA / multisig)",
    is_on_curve: onCurve,
    controller,
  };
}

function extensionFlag(ext) {
  if (ext.type === 4 || ext.type === 16 || ext.type === 21) return "confidential_transfer";
  if (ext.type === 12 && ext.delegate) return "permanent_delegate";
  if (ext.type === 6 && ext.state === 2) return "default_account_state_frozen";
  if (ext.type === 26 && ext.paused) return "paused";
  return null;
}

export function flaggedExtensionNames(extensions) {
  return Array.from(new Set((extensions || []).filter((e) => extensionFlag(e) !== null).map((e) => e.name)));
}

export function assessMintPostQuantum(mint, extensions, metadata, opts = {}) {
  const controllers = opts && opts.controllers ? opts.controllers : null;
  const authorities = [];
  const add = (role, key, baseNote, source) => {
    if (!key) return;
    const keyInfo = classifyAuthorityKey(key, controllers);
    let note = baseNote;
    if (keyInfo.is_on_curve) {
      note += " On-curve Ed25519 key.";
    } else if (keyInfo.controller && keyInfo.controller.label) {
      note += " Off-curve authority (" + keyInfo.controller.label + "); no Ed25519 private key — posture depends on its controlling program and signers.";
    } else {
      note += " Off-curve authority (PDA / multisig) with no Ed25519 private key; posture depends on its controlling program and signers.";
    }
    authorities.push({
      role,
      authority: key,
      source,
      key_kind: keyInfo.key_kind,
      key_kind_label: keyInfo.key_kind_label,
      is_on_curve: keyInfo.is_on_curve,
      controller: keyInfo.controller,
      note,
    });
  };

  add("Mint authority", mint.mint_authority, "Can mint new supply.", "mint");
  add("Freeze authority", mint.freeze_authority, "Can freeze or thaw any token account of this mint.", "mint");

  let tokenMetadata = null;
  for (const ext of extensions || []) {
    switch (ext.type) {
      case 1:
        add("Transfer fee config authority", ext.transfer_fee_config_authority, "Can change the Token-2022 transfer fee.", ext.name);
        add("Transfer fee withdraw authority", ext.withdraw_withheld_authority, "Can withdraw withheld transfer fees.", ext.name);
        break;
      case 3:
        add("Mint close authority", ext.close_authority, "Can close the mint account when its supply is zero.", ext.name);
        break;
      case 4:
        add("Confidential transfer authority", ext.authority, "Controls the Token-2022 confidential transfer configuration.", ext.name);
        break;
      case 10:
        add("Interest rate authority", ext.rate_authority, "Can change the interest rate applied to displayed balances.", ext.name);
        break;
      case 12:
        add("Permanent delegate", ext.delegate, "Can transfer or burn tokens from any account of this mint without the owner's signature.", ext.name);
        break;
      case 14:
        add("Transfer hook authority", ext.authority, "Can change the transfer hook program.", ext.name);
        break;
      case 16:
        add("Confidential transfer fee authority", ext.authority, "Controls the confidential transfer fee configuration.", ext.name);
        break;
      case 18:
        add("Metadata pointer authority", ext.authority, "Can change the metadata account referenced by this mint.", ext.name);
        break;
      case 19:
        tokenMetadata = ext;
        add("Metadata update authority", ext.update_authority, "Can update the Token-2022 metadata (name, symbol, URI).", ext.name);
        break;
      case 20:
        add("Group pointer authority", ext.authority, "Can change the token group address.", ext.name);
        break;
      case 21:
        add("Confidential mint-burn authority", ext.authority, "Controls the Token-2022 confidential mint-burn configuration.", ext.name);
        break;
      case 22:
        add("Group member pointer authority", ext.authority, "Can change the token group member address.", ext.name);
        break;
      case 25:
        add("Scaled UI amount authority", ext.authority, "Can change the display multiplier.", ext.name);
        break;
      case 26:
        add("Pause authority", ext.authority, "Can pause or resume minting, transfers, and burning.", ext.name);
        break;
      default:
        break;
    }
  }

  if (metadata && metadata.is_mutable && !tokenMetadata) {
    add("Metadata update authority", metadata.update_authority, "Can update the Metaplex metadata while it is mutable.", "metaplex");
  }

  const baseProgramPosture = TOKEN_PROGRAM_POSTURE[mint.token_program_id] || null;
  const liveTokenProgram = opts && opts.tokenProgramSupplyChain ? opts.tokenProgramSupplyChain : null;
  const tokenProgramInfo = baseProgramPosture
    ? {
        name: baseProgramPosture.name,
        program_id: mint.token_program_id,
        registry_status: baseProgramPosture.registry_status,
        upgrade_authority_posture: liveTokenProgram
          ? liveTokenProgram.upgrade_authority_posture
          : baseProgramPosture.upgrade_authority_posture,
        upgrade_authority: liveTokenProgram
          ? liveTokenProgram.upgrade_authority
          : baseProgramPosture.upgrade_authority,
        note: liveTokenProgram && liveTokenProgram.note ? liveTokenProgram.note : baseProgramPosture.note,
      }
    : null;

  const confidential = (extensions || []).some((e) => extensionFlag(e) === "confidential_transfer");
  const flags = [];
  if (confidential) {
    flags.push({
      flag: "confidential_transfer",
      severity: "warning",
      note:
        "Token-2022 Confidential Transfer / Confidential Mint-Burn is enabled. Confidential balances and transfers depend on the ZK ElGamal Proof program (" +
        ZK_ELGAMAL_PROOF_PROGRAM +
        "), which uses twisted ElGamal encryption and Sigma proofs over Curve25519/Ristretto255 — elliptic-curve constructions exposed to a cryptographically relevant quantum computer.",
    });
  }
  const permanent = (extensions || []).find((e) => extensionFlag(e) === "permanent_delegate");
  if (permanent) {
    flags.push({
      flag: "permanent_delegate",
      severity: "warning",
      note: "A permanent delegate (" + permanent.delegate + ") can transfer or burn tokens from any holder account of this mint.",
    });
  }
  const frozenDefault = (extensions || []).find((e) => extensionFlag(e) === "default_account_state_frozen");
  if (frozenDefault) {
    flags.push({ flag: "default_account_state_frozen", severity: "info", note: "New token accounts of this mint are frozen by default until thawed by the freeze authority." });
  }
  const paused = (extensions || []).find((e) => extensionFlag(e) === "paused");
  if (paused) flags.push({ flag: "paused", severity: "warning", note: "The mint is currently paused." });
  if (mint.mint_authority) {
    flags.push({ flag: "mint_authority_active", severity: "warning", note: "The mint authority is active: new tokens can still be minted." });
  }

  const onCurveCount = authorities.filter((a) => a.is_on_curve).length;
  const offCurveCount = authorities.length - onCurveCount;
  const exposed = authorities.length > 0;
  let authorityPosture = "immutable_authorities";
  if (onCurveCount > 0) authorityPosture = "ed25519_authority_active";
  else if (offCurveCount > 0) authorityPosture = "off_curve_authority_active";

  let summary;
  if (!exposed && !confidential) {
    summary = "All mint control authorities are revoked or unset. No active authority key controls this mint.";
  } else if (onCurveCount > 0 && offCurveCount > 0) {
    summary =
      authorities.length +
      " active authorities control this mint (" +
      onCurveCount +
      " on-curve Ed25519, " +
      offCurveCount +
      " off-curve PDA / multisig). On-curve Ed25519 keys remain exposed until revoked, moved to a PDA-controlled multisig or smart account, a typed-signer address, or covered by a PQ Key Registry registration once deployed.";
  } else if (onCurveCount > 0) {
    summary =
      onCurveCount +
      " active on-curve Ed25519 " +
      (onCurveCount === 1 ? "authority controls" : "authorities control") +
      " this mint until revoked, moved to a PDA-controlled multisig or smart account, a typed-signer address, or covered by a PQ Key Registry registration once deployed.";
  } else if (offCurveCount > 0) {
    summary =
      offCurveCount +
      " active off-curve " +
      (offCurveCount === 1 ? "authority (PDA / multisig) controls" : "authorities (PDA / multisig) control") +
      " this mint. Off-curve addresses have no Ed25519 private key; post-quantum posture depends on the controlling program and its signers.";
  } else {
    summary = "No active authority controls this mint, but confidential transfers rely on elliptic-curve cryptography via " + ZK_ELGAMAL_PROOF_PROGRAM + ".";
  }
  if (confidential && exposed) {
    summary += " Confidential transfers additionally rely on elliptic-curve (twisted ElGamal / Ristretto255) proofs via " + ZK_ELGAMAL_PROOF_PROGRAM + ".";
  }

  return {
    status: exposed || confidential ? "authority_exposed" : "pq_ready",
    authority_posture: authorityPosture,
    on_curve_authority_count: onCurveCount,
    off_curve_authority_count: offCurveCount,
    active_authorities: authorities,
    confidential_transfer: confidential,
    flags,
    summary,
    token_program: tokenProgramInfo,
  };
}

/** Applies live native SOL getSupply data to the SPL wrapped native mint audit result. */
export function applyNativeSolSupply(mint, nativeSupplyResult) {
  if (!mint || mint.mint !== NATIVE_SOL_MINT) return {};
  const decimals = Number(mint.decimals) || 9;
  const splMintSupply = String(mint.supply_raw ?? "0");
  if (nativeSupplyResult && nativeSupplyResult.total != null) {
    const total = String(nativeSupplyResult.total);
    const circulating = nativeSupplyResult.circulating != null ? String(nativeSupplyResult.circulating) : null;
    const nonCirculating = nativeSupplyResult.nonCirculating != null ? String(nativeSupplyResult.nonCirculating) : null;
    return {
      is_native_mint: true,
      spl_mint_supply: splMintSupply,
      supply_raw: total,
      supply_ui: formatUiAmount(total, decimals),
      supply_note: "Native SOL total supply (uncapped; SPL wrapped mint account holds 0)",
      native_supply: {
        total_lamports: total,
        total_ui: formatUiAmount(total, decimals),
        circulating_lamports: circulating,
        circulating_ui: circulating != null ? formatUiAmount(circulating, decimals) : null,
        non_circulating_lamports: nonCirculating,
        non_circulating_ui: nonCirculating != null ? formatUiAmount(nonCirculating, decimals) : null,
        uncapped: true,
        slot: nativeSupplyResult.slot ?? null,
      },
    };
  }
  return {
    is_native_mint: true,
    spl_mint_supply: splMintSupply,
    supply_note: "Native SOL total supply unavailable from RPC (SPL wrapped mint account holds 0)",
    native_supply: null,
  };
}
