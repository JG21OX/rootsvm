// Shared pure-JS sBPF ELF64 parser, Murmur3 syscall decoder, Base58, and SHA-256 engine.
// Maintained alongside crates/rootsvm-audit so the Cloudflare Worker and browser ELF Inspector
// run with zero WASM cold-start overhead, while rootsvm_wasm.wasm handles .rsvm compilation
// in the Playground.

const ELF_MAGIC = [0x7f, 0x45, 0x4c, 0x46];
const ELFCLASS64 = 2;
const ELFDATA2LSB = 1;
const EM_BPF = 247;
const EM_SBPF = 263;

const SHT_NOBITS = 8;
const SHT_REL = 9;
const SHT_DYNSYM = 11;
const SHN_UNDEF = 0;

const STB_GLOBAL = 1;
const STT_NOTYPE = 0;
const R_BPF_64_32 = 10;
const BPF_CALL_OPCODE = 0x85;

const CATEGORY_ORDER = {
  cpi: 0,
  panic: 1,
  logging: 2,
  pda: 3,
  crypto: 4,
  sysvar: 5,
  memory: 6,
  runtime: 7,
  unknown: 8,
};

export const KNOWN_SYSCALLS = [
  ["abort", "panic"],
  ["sol_panic_", "panic"],
  ["sol_log_", "logging"],
  ["sol_log_64_", "logging"],
  ["sol_log_compute_units_", "logging"],
  ["sol_log_pubkey", "logging"],
  ["sol_log_data", "logging"],
  ["sol_create_program_address", "pda"],
  ["sol_try_find_program_address", "pda"],
  ["sol_sha256", "crypto"],
  ["sol_sha512", "crypto"],
  ["sol_keccak256", "crypto"],
  ["sol_blake3", "crypto"],
  ["sol_secp256k1_recover", "crypto"],
  ["sol_curve_validate_point", "crypto"],
  ["sol_curve_group_op", "crypto"],
  ["sol_curve_multiscalar_mul", "crypto"],
  ["sol_curve_pairing_map", "crypto"],
  ["sol_alt_bn128_group_op", "crypto"],
  ["sol_alt_bn128_compression", "crypto"],
  ["sol_poseidon", "crypto"],
  ["sol_keccak_p1600", "crypto"],
  ["sol_alt_bn128_addition", "crypto"],
  ["sol_alt_bn128_multiplication", "crypto"],
  ["sol_alt_bn128_pairing", "crypto"],
  ["sol_curve_decompress", "crypto"],
  ["sol_big_mod_exp", "crypto"],
  ["sol_get_clock_sysvar", "sysvar"],
  ["sol_get_epoch_schedule_sysvar", "sysvar"],
  ["sol_get_fees_sysvar", "sysvar"],
  ["sol_get_rent_sysvar", "sysvar"],
  ["sol_get_last_restart_slot", "sysvar"],
  ["sol_get_epoch_rewards_sysvar", "sysvar"],
  ["sol_get_epoch_stake", "sysvar"],
  ["sol_get_sysvar", "sysvar"],
  ["sol_memcpy_", "memory"],
  ["sol_memmove_", "memory"],
  ["sol_memcmp_", "memory"],
  ["sol_memset_", "memory"],
  ["sol_invoke_signed_c", "cpi"],
  ["sol_invoke_signed_rust", "cpi"],
  ["sol_alloc_free_", "runtime"],
  ["sol_set_return_data", "runtime"],
  ["sol_get_return_data", "runtime"],
  ["sol_get_stack_height", "runtime"],
  ["sol_get_processed_sibling_instruction", "runtime"],
  ["sol_remaining_compute_units", "runtime"],
];

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: false });

function rotl32(x, r) {
  return ((x << r) | (x >>> (32 - r))) >>> 0;
}

export function murmur3_32(bytes, seed = 0) {
  const c1 = 0xcc9e2d51;
  const c2 = 0x1b873593;
  let h1 = seed >>> 0;
  const len = bytes.length;
  const nblocks = len >>> 2;

  for (let i = 0; i < nblocks; i++) {
    const base = i * 4;
    let k1 =
      (bytes[base] |
        (bytes[base + 1] << 8) |
        (bytes[base + 2] << 16) |
        (bytes[base + 3] << 24)) >>>
      0;
    k1 = Math.imul(k1, c1) >>> 0;
    k1 = rotl32(k1, 15);
    k1 = Math.imul(k1, c2) >>> 0;

    h1 = (h1 ^ k1) >>> 0;
    h1 = rotl32(h1, 13);
    h1 = (Math.imul(h1, 5) + 0xe6546b64) >>> 0;
  }

  const tailOff = nblocks * 4;
  let k1 = 0;
  const rem = len & 3;
  if (rem === 3) k1 ^= bytes[tailOff + 2] << 16;
  if (rem >= 2) k1 ^= bytes[tailOff + 1] << 8;
  if (rem >= 1) {
    k1 ^= bytes[tailOff];
    k1 = Math.imul(k1 >>> 0, c1) >>> 0;
    k1 = rotl32(k1, 15);
    k1 = Math.imul(k1, c2) >>> 0;
    h1 = (h1 ^ k1) >>> 0;
  }

  h1 = (h1 ^ len) >>> 0;
  h1 = (h1 ^ (h1 >>> 16)) >>> 0;
  h1 = Math.imul(h1, 0x85ebca6b) >>> 0;
  h1 = (h1 ^ (h1 >>> 13)) >>> 0;
  h1 = Math.imul(h1, 0xc2b2ae35) >>> 0;
  h1 = (h1 ^ (h1 >>> 16)) >>> 0;
  return h1 >>> 0;
}

export function hashSymbolName(name) {
  return murmur3_32(textEncoder.encode(name), 0);
}

export function formatHash(hash) {
  return "0x" + (hash >>> 0).toString(16).padStart(8, "0");
}

const SYSCALL_BY_HASH = new Map();
const SYSCALL_BY_NAME = new Map();
for (const [name, category] of KNOWN_SYSCALLS) {
  const h = hashSymbolName(name);
  SYSCALL_BY_HASH.set(h, { name, category });
  SYSCALL_BY_NAME.set(name, category);
}

export function lookupSyscall(hash) {
  return SYSCALL_BY_HASH.get(hash >>> 0) || null;
}

export function lookupSyscallByName(name) {
  return SYSCALL_BY_NAME.get(name) || null;
}

export async function sha256Hex(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const digest = await crypto.subtle.digest("SHA-256", view);
  const out = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < out.length; i++) {
    hex += out[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export async function dualHash(elfRegion) {
  const bytes = elfRegion instanceof Uint8Array ? elfRegion : new Uint8Array(elfRegion);
  let strippedLen = bytes.length;
  while (strippedLen > 0 && bytes[strippedLen - 1] === 0) {
    strippedLen--;
  }
  const [padded_sha256, stripped_sha256] = await Promise.all([
    sha256Hex(bytes),
    sha256Hex(bytes.subarray(0, strippedLen)),
  ]);
  return {
    padded_sha256,
    padded_len: bytes.length,
    stripped_sha256,
    stripped_len: strippedLen,
  };
}

export function normalizeHex(s) {
  if (typeof s !== "string") return null;
  let t = s.trim();
  if (t.startsWith("0x") || t.startsWith("0X")) t = t.slice(2);
  if (!/^[0-9a-fA-F]{64}$/.test(t)) return null;
  return t.toLowerCase();
}

export function matchDigest(expectedHex, digests) {
  const h = normalizeHex(expectedHex);
  if (!h) return null;
  const padded = h === digests.padded_sha256;
  const stripped = h === digests.stripped_sha256;
  if (padded && stripped) return "padded_and_stripped";
  if (padded) return "padded";
  if (stripped) return "stripped";
  if (digests.elf_extent_sha256 && h === digests.elf_extent_sha256) return "elf_extent";
  return null;
}

function readU16(view, off) {
  if (off + 2 > view.byteLength) throw new Error("truncated u16 at offset " + off);
  return view.getUint16(off, true);
}

function readU32(view, off) {
  if (off + 4 > view.byteLength) throw new Error("truncated u32 at offset " + off);
  return view.getUint32(off, true);
}

function readU64(view, off) {
  if (off + 8 > view.byteLength) throw new Error("truncated u64 at offset " + off);
  const lo = view.getUint32(off, true);
  const hi = view.getUint32(off + 4, true);
  return hi * 4294967296 + lo;
}

function readCStr(table, offset) {
  if (!table || offset >= table.length) return "";
  let end = offset;
  while (end < table.length && table[end] !== 0) end++;
  return textDecoder.decode(table.subarray(offset, end));
}

function sectionTypeName(shType) {
  switch (shType) {
    case 0: return "NULL";
    case 1: return "PROGBITS";
    case 2: return "SYMTAB";
    case 3: return "STRTAB";
    case 4: return "RELA";
    case 5: return "HASH";
    case 6: return "DYNAMIC";
    case 7: return "NOTE";
    case 8: return "NOBITS";
    case 9: return "REL";
    case 11: return "DYNSYM";
    default: return "0x" + shType.toString(16);
  }
}

function sliceChecked(bytes, offset, size) {
  if (offset < 0 || size < 0 || offset + size > bytes.length) return null;
  return bytes.subarray(offset, offset + size);
}

export function sbpfVersionFromFlags(flags) {
  if (flags === 0) return "v0";
  if (flags === 1) return "v1";
  if (flags === 2) return "v2";
  if (flags === 3) return "v3";
  return "unknown(0x" + (flags >>> 0).toString(16) + ")";
}

// Checks an sBPF v3 ELF against the strict header rules of the runtime loader
// (SIMD-0189; solana-sbpf 0.32 load_with_strict_parser), matching
// strict_v3_issues in crates/rootsvm-audit/src/elf.rs. Only the first one or two
// program headers are checked; later headers, such as the PT_NULL header the
// Rust linker adds, are ignored, as the loader ignores them.
function strictV3Issues(bytes, view) {
  const EHDR_SIZE = 64;
  const PHDR_SIZE = 56;
  const INSN_SIZE = 8;
  const REGION_SIZE = 0x100000000;
  const TEXT_VADDR = 0x100000000;
  const hex = (n) => "0x" + n.toString(16);

  const issues = [];
  const e_phoff = readU64(view, 32);
  const e_ehsize = readU16(view, 52);
  const e_phentsize = readU16(view, 54);
  const e_phnum = readU16(view, 56);
  const tableEnd = EHDR_SIZE + PHDR_SIZE * e_phnum;

  let identOk = bytes[6] === 1 && bytes[7] === 0 && bytes[8] === 0;
  for (let i = 9; i < 16; i++) identOk = identOk && bytes[i] === 0;
  if (!identOk) {
    issues.push("e_ident version, OS ABI, ABI version, or padding is non-zero (strict sBPF v3 requires 1, 0, 0, and zero padding)");
  }
  const machine = readU16(view, 18);
  if (machine !== EM_BPF) {
    issues.push(`e_machine is ${machine} (strict sBPF v3 requires EM_BPF 247)`);
  }
  const e_version = readU32(view, 20);
  if (e_version !== 1) {
    issues.push(`e_version is ${e_version} (strict sBPF v3 requires EV_CURRENT 1)`);
  }
  if (e_phoff !== EHDR_SIZE || e_ehsize !== EHDR_SIZE || e_phentsize !== PHDR_SIZE || e_phnum === 0 || tableEnd > bytes.length) {
    issues.push("invalid program header table (strict sBPF v3 requires e_phoff=64, e_ehsize=64, e_phentsize=56, e_phnum>=1, and the table inside the file)");
    return issues;
  }

  const phdr = (i) => {
    const base = EHDR_SIZE + i * PHDR_SIZE;
    return {
      p_type: readU32(view, base),
      p_flags: readU32(view, base + 4),
      p_offset: readU64(view, base + 8),
      p_vaddr: readU64(view, base + 16),
      p_paddr: readU64(view, base + 24),
      p_filesz: readU64(view, base + 32),
      p_memsz: readU64(view, base + 40),
    };
  };

  // PHDR[0] is the optional PF_R .rodata segment; otherwise it is .text.
  const first = phdr(0);
  const checked = [];
  let textIndex = 0;
  if (first.p_flags === 4) {
    if (e_phnum < 2) {
      issues.push("PHDR[0] is PF_R but there is no second program header for .text (strict sBPF v3)");
      return issues;
    }
    checked.push([0, first, 4, 0, ".rodata"]);
    textIndex = 1;
  }
  const text = phdr(textIndex);
  checked.push([textIndex, text, 1, TEXT_VADDR, ".text"]);

  let expectedOffset = tableEnd;
  let headersOk = true;
  for (const [idx, ph, flags, vaddr, name] of checked) {
    const bad = [];
    if (ph.p_type !== 1) bad.push(`p_type ${ph.p_type} (expected PT_LOAD)`);
    if (ph.p_flags !== flags) bad.push(`p_flags 0x${ph.p_flags.toString(16)} (expected ${flags} for ${name})`);
    if (ph.p_offset !== expectedOffset) bad.push(`p_offset ${ph.p_offset} (expected contiguous offset ${expectedOffset})`);
    if (ph.p_offset >= bytes.length || ph.p_offset % INSN_SIZE !== 0) bad.push(`p_offset ${ph.p_offset} is outside the file or not 8-byte aligned`);
    if (ph.p_vaddr !== vaddr) bad.push(`p_vaddr ${hex(ph.p_vaddr)} (expected ${hex(vaddr)})`);
    if (ph.p_paddr !== vaddr) bad.push(`p_paddr ${hex(ph.p_paddr)} (expected ${hex(vaddr)})`);
    if (ph.p_filesz !== ph.p_memsz) bad.push(`p_filesz ${ph.p_filesz} differs from p_memsz ${ph.p_memsz}`);
    if (ph.p_filesz > Math.max(0, bytes.length - ph.p_offset)) bad.push(`p_filesz ${ph.p_filesz} extends past the end of the file`);
    if (ph.p_filesz % INSN_SIZE !== 0) bad.push(`p_filesz ${ph.p_filesz} is not 8-byte aligned`);
    if (ph.p_memsz >= REGION_SIZE) bad.push(`p_memsz ${ph.p_memsz} does not fit in 32 bits`);
    if (bad.length > 0) {
      headersOk = false;
      issues.push(`PHDR[${idx}] ${name}: ${bad.join(", ")}`);
    }
    expectedOffset = ph.p_offset + ph.p_filesz;
  }

  // The loader checks e_entry only after the program headers pass.
  if (headersOk) {
    const entry = readU64(view, 24);
    const textEnd = text.p_vaddr + text.p_memsz;
    const lastByte = entry + INSN_SIZE - 1;
    if (entry % INSN_SIZE !== 0 || lastByte < text.p_vaddr || lastByte >= textEnd) {
      issues.push(`e_entry is ${hex(entry)} (strict sBPF v3 requires an 8-byte aligned address inside the .text segment ${hex(text.p_vaddr)}..${hex(textEnd)})`);
    }
  }
  return issues;
}

export async function analyzeElf(inputBytes, source = "binary.so") {
  const bytes = inputBytes instanceof Uint8Array ? inputBytes : new Uint8Array(inputBytes);
  if (bytes.length < 64) {
    throw new Error("input is too short to contain an ELF64 header (" + bytes.length + " bytes)");
  }
  for (let i = 0; i < 4; i++) {
    if (bytes[i] !== ELF_MAGIC[i]) {
      throw new Error("missing ELF magic header (\x7fELF)");
    }
  }
  if (bytes[4] !== ELFCLASS64) {
    throw new Error("unsupported ELF class " + bytes[4] + ", expected ELF64 (2)");
  }
  if (bytes[5] !== ELFDATA2LSB) {
    throw new Error("unsupported ELF endianness " + bytes[5] + ", expected little-endian (1)");
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const machine = readU16(view, 18);
  if (machine !== EM_BPF && machine !== EM_SBPF) {
    throw new Error("unsupported ELF machine " + machine + ", expected BPF (247) or sBPF (263)");
  }
  const machine_name = machine === EM_BPF ? "EM_BPF (247)" : "EM_SBPF (263)";

  const entry_point = readU64(view, 24);
  const e_phoff = readU64(view, 32);
  const e_shoff = readU64(view, 40);
  const e_flags = readU32(view, 48);
  const e_ehsize = readU16(view, 52);
  const e_phentsize = readU16(view, 54);
  const e_phnum = readU16(view, 56);
  const e_shentsize = readU16(view, 58);
  const e_shnum = readU16(view, 60);
  const e_shstrndx = readU16(view, 62);

  const sbpf_version = sbpfVersionFromFlags(e_flags);
  let maxExtent = Math.min(e_ehsize, bytes.length);

  if (e_phnum > 0 && e_phentsize >= 56) {
    const phTableEnd = e_phoff + e_phnum * e_phentsize;
    if (phTableEnd <= bytes.length) {
      maxExtent = Math.max(maxExtent, phTableEnd);
      for (let i = 0; i < e_phnum; i++) {
        const base = e_phoff + i * e_phentsize;
        const p_offset = readU64(view, base + 8);
        const p_filesz = readU64(view, base + 32);
        const end = p_offset + p_filesz;
        if (end <= bytes.length) maxExtent = Math.max(maxExtent, end);
      }
    }
  }

  const strict_v3_issues = sbpf_version === "v3" ? strictV3Issues(bytes, view) : [];

  const rawSections = [];
  if (e_shnum > 0 && e_shentsize >= 64) {
    const shTableEnd = e_shoff + e_shnum * e_shentsize;
    if (shTableEnd > bytes.length) {
      throw new Error("section header table ends at " + shTableEnd + ", beyond input length " + bytes.length);
    }
    maxExtent = Math.max(maxExtent, shTableEnd);
    for (let i = 0; i < e_shnum; i++) {
      const off = e_shoff + i * e_shentsize;
      const s = {
        sh_name: readU32(view, off),
        sh_type: readU32(view, off + 4),
        sh_flags: readU64(view, off + 8),
        sh_addr: readU64(view, off + 16),
        sh_offset: readU64(view, off + 24),
        sh_size: readU64(view, off + 32),
        sh_link: readU32(view, off + 40),
        sh_entsize: readU64(view, off + 56),
      };
      if (s.sh_type !== SHT_NOBITS && s.sh_offset + s.sh_size <= bytes.length) {
        maxExtent = Math.max(maxExtent, s.sh_offset + s.sh_size);
      }
      rawSections.push(s);
    }
  }

  const shstrSec = rawSections[e_shstrndx];
  const shstrtab = shstrSec ? sliceChecked(bytes, shstrSec.sh_offset, shstrSec.sh_size) : null;

  const sections = [];
  let textIdx = -1;
  let dynsymIdx = -1;
  for (let i = 0; i < rawSections.length; i++) {
    const rs = rawSections[i];
    const name = readCStr(shstrtab, rs.sh_name);
    if (name === ".text") textIdx = i;
    if (rs.sh_type === SHT_DYNSYM && dynsymIdx === -1) dynsymIdx = i;
    if (i > 0) {
      sections.push({
        name,
        sh_type: rs.sh_type,
        sh_type_name: sectionTypeName(rs.sh_type),
        flags: rs.sh_flags,
        addr: rs.sh_addr,
        offset: rs.sh_offset,
        size: rs.sh_size,
      });
    }
  }

  const dynsyms = [];
  const dynsymByHash = new Map();
  if (dynsymIdx !== -1) {
    const ds = rawSections[dynsymIdx];
    const strSec = rawSections[ds.sh_link];
    const strtab = strSec ? sliceChecked(bytes, strSec.sh_offset, strSec.sh_size) : null;
    const entsize = ds.sh_entsize >= 24 ? ds.sh_entsize : 24;
    const dsBytes = sliceChecked(bytes, ds.sh_offset, ds.sh_size);
    if (dsBytes) {
      const dsView = new DataView(dsBytes.buffer, dsBytes.byteOffset, dsBytes.byteLength);
      const count = Math.floor(dsBytes.length / entsize);
      for (let i = 0; i < count; i++) {
        const off = i * entsize;
        const st_name = dsView.getUint32(off, true);
        const st_info = dsBytes[off + 4];
        const st_shndx = dsView.getUint16(off + 6, true);
        const name = st_name !== 0 ? readCStr(strtab, st_name) : "";
        const bind = st_info >> 4;
        const sym_type = st_info & 0xf;
        if (st_shndx === SHN_UNDEF && name.length > 0 && bind === STB_GLOBAL && sym_type === STT_NOTYPE) {
          dynsymByHash.set(hashSymbolName(name), name);
        }
        dynsyms.push({ name, shndx: st_shndx, bind, sym_type });
      }
    }
  }

  const found = new Map();
  for (const [h, name] of dynsymByHash.entries()) {
    found.set(h, {
      name,
      category: lookupSyscallByName(name) || "unknown",
      call_sites: 0,
      in_dynsym: true,
    });
  }

  const relocatedOffsets = new Set();
  for (const rs of rawSections) {
    if (rs.sh_type !== SHT_REL) continue;
    const entsize = rs.sh_entsize >= 16 ? rs.sh_entsize : 16;
    const relBytes = sliceChecked(bytes, rs.sh_offset, rs.sh_size);
    if (!relBytes) continue;
    const relView = new DataView(relBytes.buffer, relBytes.byteOffset, relBytes.byteLength);
    const count = Math.floor(relBytes.length / entsize);
    for (let i = 0; i < count; i++) {
      const off = i * entsize;
      const r_offset = readU64(relView, off);
      const r_type = relView.getUint32(off + 8, true);
      const r_sym = relView.getUint32(off + 12, true);
      if (r_type !== R_BPF_64_32) continue;
      relocatedOffsets.add(r_offset);
      const sym = dynsyms[r_sym];
      if (sym && sym.shndx === SHN_UNDEF && sym.name.length > 0 && sym.bind === STB_GLOBAL && sym.sym_type === STT_NOTYPE) {
        const h = hashSymbolName(sym.name);
        let entry = found.get(h);
        if (!entry) {
          entry = {
            name: sym.name,
            category: lookupSyscallByName(sym.name) || "unknown",
            call_sites: 0,
            in_dynsym: true,
          };
          found.set(h, entry);
        }
        entry.call_sites += 1;
      }
    }
  }

  let text_bytes = 0;
  if (textIdx !== -1) {
    const ts = rawSections[textIdx];
    text_bytes = ts.sh_size;
    const code = sliceChecked(bytes, ts.sh_offset, ts.sh_size);
    if (code) {
      const codeView = new DataView(code.buffer, code.byteOffset, code.byteLength);
      const insnCount = Math.floor(code.length / 8);
      for (let i = 0; i < insnCount; i++) {
        const off = i * 8;
        if (code[off] !== BPF_CALL_OPCODE) continue;
        const srcReg = code[off + 1] >> 4;
        if (srcReg !== 0) continue;
        const vaddr = ts.sh_addr + off;
        const fileOff = ts.sh_offset + off;
        if (relocatedOffsets.has(vaddr) || relocatedOffsets.has(fileOff)) continue;
        const imm = codeView.getUint32(off + 4, true);
        if (imm === 0 || imm === 0xffffffff) continue;
        let entry = found.get(imm);
        if (!entry) {
          const known = lookupSyscall(imm);
          entry = {
            name: known ? known.name : (dynsymByHash.get(imm) || null),
            category: known ? known.category : "unknown",
            call_sites: 0,
            in_dynsym: false,
          };
          found.set(imm, entry);
        }
        entry.call_sites += 1;
      }
    }
  }

  const syscalls = Array.from(found.entries()).map(([h, acc]) => ({
    hash: formatHash(h),
    hash_u32: h,
    name: acc.name,
    category: acc.category,
    call_sites: acc.call_sites,
    in_dynsym: acc.in_dynsym,
  }));

  syscalls.sort((a, b) => {
    const ca = CATEGORY_ORDER[a.category] ?? 99;
    const cb = CATEGORY_ORDER[b.category] ?? 99;
    if (ca !== cb) return ca - cb;
    const na = a.name || "";
    const nb = b.name || "";
    if (na !== nb) return na < nb ? -1 : 1;
    return a.hash < b.hash ? -1 : a.hash > b.hash ? 1 : 0;
  });

  const cpi_capable = syscalls.some((s) => s.category === "cpi");
  const uses_panic = syscalls.some((s) => s.category === "panic");
  const uses_crypto_syscalls = syscalls.some((s) => s.category === "crypto");
  const unknown_syscalls = syscalls
    .filter((s) => s.category === "unknown")
    .map((s) => (s.name ? s.hash + " (" + s.name + ")" : s.hash));

  const elf_bytes = Math.min(maxExtent, bytes.length);
  const trailing_bytes = Math.max(0, bytes.length - elf_bytes);
  let trailing_all_zero = true;
  for (let i = elf_bytes; i < bytes.length; i++) {
    if (bytes[i] !== 0) {
      trailing_all_zero = false;
      break;
    }
  }

  const [elf_sha256, hashes] = await Promise.all([
    sha256Hex(bytes.subarray(0, elf_bytes)),
    dualHash(bytes),
  ]);

  return {
    source,
    machine,
    machine_name,
    e_flags,
    sbpf_version,
    entry_point,
    strict_v3_issues,
    total_bytes: bytes.length,
    elf_bytes,
    trailing_bytes,
    trailing_all_zero,
    elf_sha256,
    hashes,
    text_bytes,
    sections,
    capabilities: {
      cpi_capable,
      uses_panic,
      uses_crypto_syscalls,
      unknown_syscalls,
    },
    syscalls,
    // Standalone .so files carry no upgrade authority and are assessed as immutable.
    post_quantum: classifyPostQuantum(syscalls, true, bytes),
  };
}

// ---- Ed25519 curve check & authority controller labels ----

const ED25519_P = (1n << 255n) - 19n;
function edMod(a) {
  const r = a % ED25519_P;
  return r < 0n ? r + ED25519_P : r;
}
function edPowMod(b, e) {
  let r = 1n;
  b = edMod(b);
  while (e > 0n) {
    if (e & 1n) r = (r * b) % ED25519_P;
    b = (b * b) % ED25519_P;
    e >>= 1n;
  }
  return r;
}
const ED25519_D = edMod(-121665n * edPowMod(121666n, ED25519_P - 2n));
const ED25519_SQRT_M1 = edPowMod(2n, (ED25519_P - 1n) / 4n);

/** Returns true when the 32 bytes decode to a valid compressed Edwards25519 point. */
export function isOnCurve(bytes) {
  if (!bytes || bytes.length !== 32) return false;
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(bytes[i]);
  const sign = (y >> 255n) & 1n;
  y &= (1n << 255n) - 1n;
  if (y >= ED25519_P) return false;
  const y2 = (y * y) % ED25519_P;
  const u = edMod(y2 - 1n);
  const v = edMod(ED25519_D * y2 + 1n);
  const v3 = (((v * v) % ED25519_P) * v) % ED25519_P;
  const v7 = (((v3 * v3) % ED25519_P) * v) % ED25519_P;
  let x = (((((u * v3) % ED25519_P) * edPowMod((u * v7) % ED25519_P, (ED25519_P - 5n) / 8n)) % ED25519_P));
  const vx2 = (((v * x) % ED25519_P) * x) % ED25519_P;
  if (vx2 === u) {
    // x is a square root
  } else if (vx2 === edMod(-u)) {
    x = (x * ED25519_SQRT_M1) % ED25519_P;
  } else {
    return false;
  }
  if (x === 0n && sign === 1n) return false;
  return true;
}

/** Returns true if a base58 Solana address lies on the Ed25519 curve, false if off-curve (or invalid). */
export function isOnCurveAddress(address) {
  if (!address || typeof address !== "string") return false;
  try {
    const bytes = base58Decode(address.trim());
    return bytes.length === 32 && isOnCurve(bytes);
  } catch {
    return false;
  }
}

export const KNOWN_CONTROLLERS = {
  SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf: "Squads v4",
  SMPLecH534NA9acpos4G6x7uf3LWbCAwZQE9e8ZekMu: "Squads v3",
  GovER5Lthms3bLBqWub97yVrMmEogzX7xNjdXpPPCVZw: "SPL Governance",
  BPFLoaderUpgradeab1e11111111111111111111111: "BPF Upgradeable Loader",
  LoaderV411111111111111111111111111111111111: "Loader v4",
  "11111111111111111111111111111111": "System Program (uninitialized PDA)",
};

/** Formats a human-readable controller label for an off-curve PDA authority's owning program. */
export function labelAuthorityController(owner, exists = true) {
  if (!exists || !owner) {
    return { owner: owner || null, exists: false, label: "Off-curve PDA (uninitialized)" };
  }
  if (KNOWN_CONTROLLERS[owner]) {
    return { owner, exists: true, label: KNOWN_CONTROLLERS[owner] };
  }
  const shortOwner = owner.length > 12 ? owner.slice(0, 4) + "…" + owner.slice(-4) : owner;
  return { owner, exists: true, label: "Program-owned PDA (" + shortOwner + ")" };
}

/** Classifies an upgrade authority descriptor or address into an upgrade_authority_posture string. */
export function classifyUpgradeAuthorityPosture(input) {
  if (input === true || input == null) return "immutable";
  if (input === false) return "ed25519_upgradeable";
  if (input === "immutable" || input === "ed25519_upgradeable" || input === "pda_or_off_curve_authority") {
    return input;
  }
  if (typeof input === "string") {
    return isOnCurveAddress(input) ? "ed25519_upgradeable" : "pda_or_off_curve_authority";
  }
  if (input instanceof Uint8Array) {
    return isOnCurve(input) ? "ed25519_upgradeable" : "pda_or_off_curve_authority";
  }
  if (typeof input === "object") {
    if (input.status !== "upgradeable" || !input.authority) return "immutable";
    return isOnCurveAddress(input.authority) ? "ed25519_upgradeable" : "pda_or_off_curve_authority";
  }
  return "immutable";
}

// ---- Post-quantum readiness ----

/** Proposed SIMD-0579 (status: Idea, not yet active on mainnet) Keccak-p[1600] permutation syscall. */
export const KECCAK_P1600_SYSCALL = "sol_keccak_p1600";
export const SHA512_SYSCALL = "sol_sha512";

export const HASH_SYSCALLS = [
  KECCAK_P1600_SYSCALL,
  "sol_sha256",
  SHA512_SYSCALL,
  "sol_keccak256",
  "sol_blake3",
  "sol_poseidon",
];

/** Native ECC signature-verification precompiles and their base58 program IDs. */
export const ECC_PRECOMPILE_IDS = [
  ["Ed25519SigVerify", "Ed25519SigVerify111111111111111111111111111"],
  ["KeccakSecp256k1", "KeccakSecp256k11111111111111111111111111111"],
  ["Secp256r1SigVerify", "Secp256r1SigVerify1111111111111111111111111"],
];

/** Native ZK ElGamal Proof program ID (Curve25519/Ristretto255 twisted ElGamal & Sigma proofs). */
export const ZK_ELGAMAL_PROOF_PROGRAM = "ZkE1Gama1Proof11111111111111111111111111111";

/** Solana Instructions sysvar ID (informational signal for precompile instruction inspection). */
export const INSTRUCTIONS_SYSVAR = "Sysvar1nstructions1111111111111111111111111";

/** Quantum-vulnerable elliptic-curve syscalls: sol_secp256*, sol_alt_bn128_*, sol_curve_*. */
export function isEccSyscall(name) {
  return (
    typeof name === "string" &&
    (name.startsWith("sol_secp256") ||
      name.startsWith("sol_alt_bn128_") ||
      name.startsWith("sol_curve_"))
  );
}

export function isBn254Syscall(name) {
  return typeof name === "string" && name.startsWith("sol_alt_bn128_");
}

export function isHashSyscall(name) {
  return HASH_SYSCALLS.includes(name);
}

function containsBytes(haystack, needle) {
  if (!haystack || !needle || needle.length === 0 || haystack.length < needle.length) return false;
  const limit = haystack.length - needle.length;
  for (let i = 0; i <= limit; i++) {
    let matched = true;
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) {
        matched = false;
        break;
      }
    }
    if (matched) return true;
  }
  return false;
}

/** Decoded 32-byte program IDs for the native ECC signature-verification precompiles. */
export function eccPrecompileProgramIds() {
  return ECC_PRECOMPILE_IDS.map(([name, address]) => {
    const bytes = base58Decode(address);
    if (bytes.length !== 32) {
      throw new Error(name + " program ID did not decode to 32 bytes");
    }
    return { name, address, bytes };
  });
}

/**
 * Returns native ECC signature-verification precompiles whose 32-byte program IDs
 * are embedded in the ELF bytes, including .rodata.
 */
export function detectEccPrecompiles(elfBytes) {
  if (!elfBytes || !elfBytes.length) return [];
  const found = [];
  for (const entry of eccPrecompileProgramIds()) {
    if (containsBytes(elfBytes, entry.bytes)) found.push(entry.name);
  }
  return found;
}

/** Returns true when the 32-byte ZK ElGamal Proof program ID is embedded in elfBytes. */
export function detectZkElGamalProof(elfBytes) {
  if (!elfBytes || !elfBytes.length) return false;
  const id = base58Decode(ZK_ELGAMAL_PROOF_PROGRAM);
  return id.length === 32 && containsBytes(elfBytes, id);
}

/** Returns true when the 32-byte Instructions sysvar ID is embedded in elfBytes. */
export function detectInstructionsSysvar(elfBytes) {
  if (!elfBytes || !elfBytes.length) return false;
  const id = base58Decode(INSTRUCTIONS_SYSVAR);
  return id.length === 32 && containsBytes(elfBytes, id);
}

function readinessSummary(
  status,
  posture,
  eccSyscalls,
  eccPrecompiles,
  usesZkElGamal,
  usesInstructionsSysvar,
  bn254Exposed,
  immutableEccLocked
) {
  const parts = [];
  if (status === "pq_ready") {
    parts.push(
      "Immutable bytecode with no elliptic-curve syscall imports and no embedded ECC precompile or ZK ElGamal Proof program IDs. Does not cover caller Ed25519 signers, fee payers, or uninspected CPI targets."
    );
  } else if (status === "upgrade_authority_exposed") {
    if (posture === "pda_or_off_curve_authority") {
      parts.push(
        "No elliptic-curve syscall imports and no embedded ECC precompile or ZK ElGamal Proof program IDs. The program is upgradeable by an off-curve authority (PDA, multisig, or governance account with no Ed25519 private key); post-quantum posture depends on the controlling program and its signers."
      );
    } else {
      parts.push(
        "No elliptic-curve syscall imports and no embedded ECC precompile or ZK ElGamal Proof program IDs. The program remains upgradeable by an on-curve Ed25519 upgrade authority until revoked, moved to a PDA-controlled multisig or smart account, a typed-signer address, or covered by a PQ Key Registry registration once deployed."
      );
    }
  } else {
    const sources = [];
    if (eccSyscalls.length) sources.push("elliptic-curve syscall imports");
    if (eccPrecompiles.length) sources.push("embedded native elliptic-curve signature-verification precompile program IDs");
    if (usesZkElGamal) sources.push("embedded ZK ElGamal Proof program ID (Curve25519/Ristretto255)");
    const source = sources.length ? sources.join(" and ") : "elliptic-curve verification";
    if (posture === "immutable") {
      parts.push("The deployed bytecode contains " + source + ".");
    } else if (posture === "pda_or_off_curve_authority") {
      parts.push(
        "The deployed bytecode contains " +
          source +
          ". The program is upgradeable by an off-curve authority (PDA, multisig, or governance account)."
      );
    } else {
      parts.push(
        "The deployed bytecode contains " +
          source +
          ". The program is upgradeable by an on-curve Ed25519 upgrade authority."
      );
    }
  }
  if (immutableEccLocked) {
    parts.push(
      "Immutable ECC (cannot migrate): the program has no upgrade authority key to compromise, but its elliptic-curve verification is permanently locked in and cannot migrate if the curve weakens."
    );
  }
  if (bn254Exposed) {
    parts.push(
      "BN254 (alt_bn128) exposure: the program uses the alt_bn128 pairing curve, which is quantum-vulnerable; claims of near-term classical weakness are disputed."
    );
  }
  if (usesInstructionsSysvar) {
    parts.push(
      "References the Instructions sysvar (Sysvar1nstructions1111111111111111111111111), which can inspect precompile instructions without embedding a precompile program ID directly."
    );
  }
  return parts.join(" ");
}

/**
 * Classifies syscall imports, embedded ECC/ZK program IDs, Instructions sysvar,
 * and upgrade authority posture (immutable, on-curve Ed25519, or off-curve PDA).
 */
export function classifyPostQuantum(syscalls, authorityOrPosture, elfBytes, knownSignals) {
  const posture = classifyUpgradeAuthorityPosture(authorityOrPosture);
  const immutable = posture === "immutable";
  const names = (syscalls || []).map((s) => (typeof s === "string" ? s : s && s.name)).filter(Boolean);
  const ecc = Array.from(new Set(names.filter(isEccSyscall))).sort();
  const hash = Array.from(new Set(names.filter(isHashSyscall))).sort();
  let precompiles = [];
  let usesZkElGamal = false;
  let usesInstructionsSysvar = false;
  if (elfBytes && elfBytes.length) {
    precompiles = detectEccPrecompiles(elfBytes);
    usesZkElGamal = detectZkElGamalProof(elfBytes);
    usesInstructionsSysvar = detectInstructionsSysvar(elfBytes);
  } else if (Array.isArray(knownSignals)) {
    precompiles = knownSignals.filter((name) => typeof name === "string");
  } else if (knownSignals && typeof knownSignals === "object") {
    precompiles = Array.isArray(knownSignals.ecc_precompiles)
      ? knownSignals.ecc_precompiles.filter((name) => typeof name === "string")
      : [];
    usesZkElGamal = Boolean(knownSignals.uses_zk_elgamal_proof);
    usesInstructionsSysvar = Boolean(knownSignals.uses_instructions_sysvar);
  }
  precompiles = Array.from(new Set(precompiles)).sort();
  const eccPresent = ecc.length > 0 || precompiles.length > 0 || usesZkElGamal;
  const status = eccPresent ? "ecc_bytecode" : immutable ? "pq_ready" : "upgrade_authority_exposed";
  const bn254Exposed = ecc.some(isBn254Syscall);
  const immutableEccLocked = eccPresent && immutable;
  return {
    status,
    upgrade_authority_posture: posture,
    ecc_syscalls: ecc,
    ecc_precompiles: precompiles,
    uses_zk_elgamal_proof: usesZkElGamal,
    uses_instructions_sysvar: usesInstructionsSysvar,
    hash_syscalls: hash,
    uses_keccak_p1600: hash.includes(KECCAK_P1600_SYSCALL),
    uses_sha512: hash.includes(SHA512_SYSCALL),
    bn254_exposed: bn254Exposed,
    immutable_ecc_locked: immutableEccLocked,
    summary: readinessSummary(
      status,
      posture,
      ecc,
      precompiles,
      usesZkElGamal,
      usesInstructionsSysvar,
      bn254Exposed,
      immutableEccLocked
    ),
  };
}

const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_MAP = new Int8Array(128).fill(-1);
for (let i = 0; i < B58_ALPHABET.length; i++) {
  B58_MAP[B58_ALPHABET.charCodeAt(i)] = i;
}

export function base58Decode(str) {
  if (typeof str !== "string" || str.length === 0) {
    throw new Error("empty base58 string");
  }
  const bytes = [0];
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 128 || B58_MAP[code] === -1) {
      throw new Error("invalid base58 character at index " + i);
    }
    let carry = B58_MAP[code];
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  let leadingZeros = 0;
  while (leadingZeros < str.length && str[leadingZeros] === "1") {
    leadingZeros++;
  }
  const out = new Uint8Array(leadingZeros + bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    out[leadingZeros + i] = bytes[bytes.length - 1 - i];
  }
  // Handle pure leading zeros edge case
  if (leadingZeros === str.length) {
    return new Uint8Array(leadingZeros);
  }
  return out;
}

export function base58Encode(bytes) {
  if (bytes.length === 0) return "";
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  const digits = [0];
  for (let i = zeros; i < bytes.length; i++) {
    let carry = bytes[i];
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let out = "1".repeat(zeros);
  if (zeros < bytes.length) {
    for (let i = digits.length - 1; i >= 0; i--) {
      out += B58_ALPHABET[digits[i]];
    }
  }
  return out;
}

export function isValidSolanaPubkey(str) {
  try {
    const decoded = base58Decode(String(str || "").trim());
    return decoded.length === 32;
  } catch {
    return false;
  }
}

export function decodeBase64(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}
