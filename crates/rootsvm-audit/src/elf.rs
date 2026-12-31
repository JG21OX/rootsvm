//! Pure-Rust ELF64 sBPF binary parser and syscall extractor.

use crate::hash::{dual_hash, sha256_hex, DualHash};
use crate::pubkey::Pubkey;
use crate::syscalls::{
    format_hash, hash_symbol_name, lookup_syscall, lookup_syscall_by_name, SyscallCategory,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EM_BPF: u16 = 247;
const EM_SBPF: u16 = 263;

const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_R: u32 = 4;
const SBPF_V3_TEXT_VADDR: u64 = 0x1_0000_0000;

const SHT_NOBITS: u32 = 8;
const SHT_REL: u32 = 9;
const SHT_DYNSYM: u32 = 11;
const SHN_UNDEF: u16 = 0;

const STB_GLOBAL: u8 = 1;
const STT_NOTYPE: u8 = 0;

/// Solana BPF 32-bit call relocation type (`R_BPF_64_32`).
const R_BPF_64_32: u32 = 10;
/// BPF / sBPF `call` instruction opcode.
const BPF_CALL_OPCODE: u8 = 0x85;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ElfError {
    #[error("input is too short to contain an ELF64 header ({0} bytes)")]
    TooShort(usize),
    #[error("missing ELF magic header (\x7fELF)")]
    BadMagic,
    #[error("unsupported ELF class {0}, expected ELF64 (2)")]
    UnsupportedClass(u8),
    #[error("unsupported ELF endianness {0}, expected little-endian (1)")]
    UnsupportedEndianness(u8),
    #[error("unsupported ELF machine {0}, expected BPF (247) or sBPF (263)")]
    UnsupportedMachine(u16),
    #[error("malformed ELF header or table bounds: {0}")]
    Malformed(String),
}

/// sBPF ISA version encoded in the ELF `e_flags` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SbpfVersion {
    V0,
    V1,
    V2,
    V3,
    Unknown(u32),
}

impl SbpfVersion {
    pub fn from_flags(flags: u32) -> Self {
        match flags {
            0 => SbpfVersion::V0,
            1 => SbpfVersion::V1,
            2 => SbpfVersion::V2,
            3 => SbpfVersion::V3,
            other => SbpfVersion::Unknown(other),
        }
    }

    pub fn label(self) -> String {
        match self {
            SbpfVersion::V0 => "v0".into(),
            SbpfVersion::V1 => "v1".into(),
            SbpfVersion::V2 => "v2".into(),
            SbpfVersion::V3 => "v3".into(),
            SbpfVersion::Unknown(f) => format!("unknown(0x{f:x})"),
        }
    }
}

/// Parsed ELF64 section header entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ElfSection {
    pub name: String,
    pub sh_type: u32,
    pub sh_type_name: String,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
}

/// Security-relevant capabilities derived from the ELF's syscalls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ElfCapabilities {
    pub cpi_capable: bool,
    pub uses_panic: bool,
    pub uses_crypto_syscalls: bool,
    pub unknown_syscalls: Vec<String>,
}

/// Detailed syscall entry extracted from an sBPF ELF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SyscallInfo {
    pub hash: String,
    pub hash_u32: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub category: SyscallCategory,
    pub call_sites: usize,
    pub in_dynsym: bool,
}

/// Compact syscall entry included inside an audit report's `elf` summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ElfSyscallSummary {
    pub hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub category: SyscallCategory,
    pub call_sites: usize,
}

/// Compact sBPF ELF summary embedded in each `ProgramAudit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ElfSummary {
    pub sbpf_version: SbpfVersion,
    pub elf_bytes: usize,
    pub total_bytes: usize,
    pub trailing_zero_bytes: usize,
    pub text_bytes: usize,
    pub cpi_capable: bool,
    pub uses_panic: bool,
    pub uses_crypto_syscalls: bool,
    pub syscall_count: usize,
    pub syscalls: Vec<ElfSyscallSummary>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unknown_syscalls: Vec<String>,
}

/// Full sBPF ELF analysis returned by `rootsvm elf`.
#[derive(Debug, Clone, Serialize)]
pub struct ElfAnalysis {
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub programdata: Option<Pubkey>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot: Option<u64>,
    pub machine: u16,
    pub machine_name: String,
    pub e_flags: u32,
    pub sbpf_version: SbpfVersion,
    pub entry_point: u64,
    /// Non-empty when an sBPF v3 ELF violates strict SIMD-0189 header rules (unloadable on Agave / LiteSVM).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub strict_v3_issues: Vec<String>,
    pub total_bytes: usize,
    pub elf_bytes: usize,
    pub trailing_bytes: usize,
    pub trailing_all_zero: bool,
    pub elf_sha256: String,
    pub hashes: DualHash,
    pub text_bytes: usize,
    pub sections: Vec<ElfSection>,
    pub capabilities: ElfCapabilities,
    pub syscalls: Vec<SyscallInfo>,
    /// Post-quantum readiness of the syscall imports. A standalone `.so` file is
    /// assessed as immutable; on-chain inspection applies the live upgrade authority.
    pub post_quantum: crate::post_quantum::PostQuantumReadiness,
}

impl ElfAnalysis {
    /// Recomputes post-quantum readiness with the program's upgrade authority posture.
    pub fn set_upgrade_authority_posture(&mut self, immutable: bool) {
        let posture = if immutable {
            crate::post_quantum::UpgradeAuthorityPosture::Immutable
        } else {
            crate::post_quantum::UpgradeAuthorityPosture::Ed25519Upgradeable
        };
        self.set_upgrade_authority_posture_kind(posture);
    }

    /// Recomputes post-quantum readiness using an optional upgrade authority public key,
    /// distinguishing on-curve Ed25519 keys from off-curve PDAs.
    pub fn set_upgrade_authority(&mut self, authority: Option<&Pubkey>) {
        let posture = crate::post_quantum::UpgradeAuthorityPosture::from_authority(authority);
        self.set_upgrade_authority_posture_kind(posture);
    }

    /// Recomputes post-quantum readiness with an explicit `UpgradeAuthorityPosture`.
    pub fn set_upgrade_authority_posture_kind(
        &mut self,
        posture: crate::post_quantum::UpgradeAuthorityPosture,
    ) {
        let precompiles = self.post_quantum.ecc_precompiles.clone();
        let uses_zk = self.post_quantum.uses_zk_elgamal_proof;
        let uses_sysvar = self.post_quantum.uses_instructions_sysvar;
        self.post_quantum = crate::post_quantum::classify_full(
            self.syscalls.iter().filter_map(|s| s.name.as_deref()),
            posture,
            precompiles,
            uses_zk,
            uses_sysvar,
        );
    }

    /// Produces a compact summary suitable for `ProgramAudit` JSON and Markdown reports.
    pub fn summary(&self) -> ElfSummary {
        let trailing_zero_bytes = if self.trailing_all_zero {
            self.trailing_bytes
        } else {
            0
        };
        ElfSummary {
            sbpf_version: self.sbpf_version,
            elf_bytes: self.elf_bytes,
            total_bytes: self.total_bytes,
            trailing_zero_bytes,
            text_bytes: self.text_bytes,
            cpi_capable: self.capabilities.cpi_capable,
            uses_panic: self.capabilities.uses_panic,
            uses_crypto_syscalls: self.capabilities.uses_crypto_syscalls,
            syscall_count: self.syscalls.len(),
            syscalls: self
                .syscalls
                .iter()
                .map(|s| ElfSyscallSummary {
                    hash: s.hash.clone(),
                    name: s.name.clone(),
                    category: s.category,
                    call_sites: s.call_sites,
                })
                .collect(),
            unknown_syscalls: self.capabilities.unknown_syscalls.clone(),
        }
    }
}

struct RawSection {
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_entsize: u64,
}

#[derive(Clone)]
struct DynSym {
    name: String,
    shndx: u16,
    bind: u8,
    sym_type: u8,
}

fn read_u16(bytes: &[u8], off: usize) -> Result<u16, ElfError> {
    let slice = bytes
        .get(off..off + 2)
        .ok_or_else(|| ElfError::Malformed(format!("truncated u16 at offset {off}")))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], off: usize) -> Result<u32, ElfError> {
    let slice = bytes
        .get(off..off + 4)
        .ok_or_else(|| ElfError::Malformed(format!("truncated u32 at offset {off}")))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(bytes: &[u8], off: usize) -> Result<u64, ElfError> {
    let slice = bytes
        .get(off..off + 8)
        .ok_or_else(|| ElfError::Malformed(format!("truncated u64 at offset {off}")))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_cstr(table: &[u8], offset: usize) -> String {
    if offset >= table.len() {
        return String::new();
    }
    let slice = &table[offset..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

fn section_type_name(sh_type: u32) -> String {
    match sh_type {
        0 => "NULL".into(),
        1 => "PROGBITS".into(),
        2 => "SYMTAB".into(),
        3 => "STRTAB".into(),
        4 => "RELA".into(),
        5 => "HASH".into(),
        6 => "DYNAMIC".into(),
        7 => "NOTE".into(),
        8 => "NOBITS".into(),
        9 => "REL".into(),
        11 => "DYNSYM".into(),
        other => format!("0x{other:x}"),
    }
}

fn slice_checked(bytes: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let len = usize::try_from(size).ok()?;
    let end = start.checked_add(len)?;
    bytes.get(start..end)
}

/// Parses an ELF64 sBPF binary (either a raw `.so` file or the ELF region of `ProgramData`).
pub fn analyze_elf(
    bytes: &[u8],
    source: impl Into<String>,
    programdata: Option<Pubkey>,
    slot: Option<u64>,
) -> Result<ElfAnalysis, ElfError> {
    if bytes.len() < 64 {
        return Err(ElfError::TooShort(bytes.len()));
    }
    if &bytes[0..4] != ELF_MAGIC {
        return Err(ElfError::BadMagic);
    }
    if bytes[4] != ELFCLASS64 {
        return Err(ElfError::UnsupportedClass(bytes[4]));
    }
    if bytes[5] != ELFDATA2LSB {
        return Err(ElfError::UnsupportedEndianness(bytes[5]));
    }

    let machine = read_u16(bytes, 18)?;
    if machine != EM_BPF && machine != EM_SBPF {
        return Err(ElfError::UnsupportedMachine(machine));
    }
    let machine_name = match machine {
        EM_BPF => "EM_BPF (247)".into(),
        EM_SBPF => "EM_SBPF (263)".into(),
        _ => format!("{machine}"),
    };

    let entry_point = read_u64(bytes, 24)?;
    let e_phoff = read_u64(bytes, 32)?;
    let e_shoff = read_u64(bytes, 40)?;
    let e_flags = read_u32(bytes, 48)?;
    let e_ehsize = read_u16(bytes, 52)?;
    let e_phentsize = read_u16(bytes, 54)?;
    let e_phnum = read_u16(bytes, 56)?;
    let e_shentsize = read_u16(bytes, 58)?;
    let e_shnum = read_u16(bytes, 60)?;
    let e_shstrndx = read_u16(bytes, 62)?;

    let sbpf_version = SbpfVersion::from_flags(e_flags);
    let mut max_extent: usize = usize::from(e_ehsize).min(bytes.len());

    // Program headers
    if e_phnum > 0 && e_phentsize >= 56 {
        let ph_table_end = usize::try_from(e_phoff)
            .ok()
            .and_then(|o| o.checked_add(usize::from(e_phnum) * usize::from(e_phentsize)))
            .ok_or_else(|| ElfError::Malformed("program header table overflow".into()))?;
        if ph_table_end <= bytes.len() {
            max_extent = max_extent.max(ph_table_end);
            for i in 0..usize::from(e_phnum) {
                let base = usize::try_from(e_phoff).unwrap() + i * usize::from(e_phentsize);
                let p_offset = read_u64(bytes, base + 8)?;
                let p_filesz = read_u64(bytes, base + 32)?;
                if let (Ok(off), Ok(sz)) = (usize::try_from(p_offset), usize::try_from(p_filesz)) {
                    if let Some(end) = off.checked_add(sz) {
                        if end <= bytes.len() {
                            max_extent = max_extent.max(end);
                        }
                    }
                }
            }
        }
    }

    /// Checks an sBPF v3 ELF against the strict header rules of the runtime loader
    /// (SIMD-0189; `solana-sbpf` 0.32 `load_with_strict_parser`). Only the first one
    /// or two program headers are checked; later headers, such as the `PT_NULL`
    /// header the Rust linker adds, are ignored, as the loader ignores them.
    fn strict_v3_issues(bytes: &[u8]) -> Result<Vec<String>, ElfError> {
        const EHDR_SIZE: usize = 64;
        const PHDR_SIZE: usize = 56;
        const INSN_SIZE: u64 = 8;
        const REGION_SIZE: u64 = 1 << 32;

        let mut issues = Vec::new();
        let e_phoff = read_u64(bytes, 32)?;
        let e_ehsize = read_u16(bytes, 52)?;
        let e_phentsize = read_u16(bytes, 54)?;
        let e_phnum = usize::from(read_u16(bytes, 56)?);
        let table_end = EHDR_SIZE + PHDR_SIZE * e_phnum;

        let ident_ok = bytes[6] == 1 // ei_version
        && bytes[7] == 0 // ei_osabi
        && bytes[8] == 0 // ei_abiversion
        && bytes[9..16].iter().all(|&b| b == 0);
        if !ident_ok {
            issues.push(
            "e_ident version, OS ABI, ABI version, or padding is non-zero (strict sBPF v3 requires 1, 0, 0, and zero padding)".into(),
        );
        }
        let machine = read_u16(bytes, 18)?;
        if machine != EM_BPF {
            issues.push(format!(
                "e_machine is {machine} (strict sBPF v3 requires EM_BPF 247)"
            ));
        }
        let e_version = read_u32(bytes, 20)?;
        if e_version != 1 {
            issues.push(format!(
                "e_version is {e_version} (strict sBPF v3 requires EV_CURRENT 1)"
            ));
        }
        if e_phoff != EHDR_SIZE as u64
            || e_ehsize != EHDR_SIZE as u16
            || e_phentsize != PHDR_SIZE as u16
            || e_phnum == 0
            || table_end > bytes.len()
        {
            issues.push(
            "invalid program header table (strict sBPF v3 requires e_phoff=64, e_ehsize=64, e_phentsize=56, e_phnum>=1, and the table inside the file)".into(),
        );
            return Ok(issues);
        }

        struct Phdr {
            p_type: u32,
            p_flags: u32,
            p_offset: u64,
            p_vaddr: u64,
            p_paddr: u64,
            p_filesz: u64,
            p_memsz: u64,
        }
        let phdr = |i: usize| -> Result<Phdr, ElfError> {
            let base = EHDR_SIZE + i * PHDR_SIZE;
            Ok(Phdr {
                p_type: read_u32(bytes, base)?,
                p_flags: read_u32(bytes, base + 4)?,
                p_offset: read_u64(bytes, base + 8)?,
                p_vaddr: read_u64(bytes, base + 16)?,
                p_paddr: read_u64(bytes, base + 24)?,
                p_filesz: read_u64(bytes, base + 32)?,
                p_memsz: read_u64(bytes, base + 40)?,
            })
        };

        // PHDR[0] is the optional PF_R .rodata segment; otherwise it is .text.
        let first = phdr(0)?;
        let (rodata, text_index) = if first.p_flags == PF_R {
            if e_phnum < 2 {
                issues.push(
                "PHDR[0] is PF_R but there is no second program header for .text (strict sBPF v3)".into(),
            );
                return Ok(issues);
            }
            (Some(first), 1)
        } else {
            (None, 0)
        };
        let text = phdr(text_index)?;

        let mut expected_offset = table_end as u64;
        let mut headers_ok = true;
        let checked = rodata
            .iter()
            .map(|ph| (0, ph, PF_R, 0, ".rodata"))
            .chain(std::iter::once((
                text_index,
                &text,
                PF_X,
                SBPF_V3_TEXT_VADDR,
                ".text",
            )));
        for (idx, ph, flags, vaddr, name) in checked {
            let mut bad = Vec::new();
            if ph.p_type != PT_LOAD {
                bad.push(format!("p_type {} (expected PT_LOAD)", ph.p_type));
            }
            if ph.p_flags != flags {
                bad.push(format!(
                    "p_flags 0x{:x} (expected {flags} for {name})",
                    ph.p_flags
                ));
            }
            if ph.p_offset != expected_offset {
                bad.push(format!(
                    "p_offset {} (expected contiguous offset {expected_offset})",
                    ph.p_offset
                ));
            }
            if ph.p_offset >= bytes.len() as u64 || ph.p_offset % INSN_SIZE != 0 {
                bad.push(format!(
                    "p_offset {} is outside the file or not 8-byte aligned",
                    ph.p_offset
                ));
            }
            if ph.p_vaddr != vaddr {
                bad.push(format!("p_vaddr 0x{:x} (expected 0x{vaddr:x})", ph.p_vaddr));
            }
            if ph.p_paddr != vaddr {
                bad.push(format!("p_paddr 0x{:x} (expected 0x{vaddr:x})", ph.p_paddr));
            }
            if ph.p_filesz != ph.p_memsz {
                bad.push(format!(
                    "p_filesz {} differs from p_memsz {}",
                    ph.p_filesz, ph.p_memsz
                ));
            }
            if ph.p_filesz > (bytes.len() as u64).saturating_sub(ph.p_offset) {
                bad.push(format!(
                    "p_filesz {} extends past the end of the file",
                    ph.p_filesz
                ));
            }
            if ph.p_filesz % INSN_SIZE != 0 {
                bad.push(format!("p_filesz {} is not 8-byte aligned", ph.p_filesz));
            }
            if ph.p_memsz >= REGION_SIZE {
                bad.push(format!("p_memsz {} does not fit in 32 bits", ph.p_memsz));
            }
            if !bad.is_empty() {
                headers_ok = false;
                issues.push(format!("PHDR[{idx}] {name}: {}", bad.join(", ")));
            }
            expected_offset = ph.p_offset.saturating_add(ph.p_filesz);
        }

        // The loader checks e_entry only after the program headers pass.
        if headers_ok {
            let entry = read_u64(bytes, 24)?;
            let text_end = text.p_vaddr.saturating_add(text.p_memsz);
            let last_byte = entry.saturating_add(INSN_SIZE - 1);
            if entry % INSN_SIZE != 0 || last_byte < text.p_vaddr || last_byte >= text_end {
                issues.push(format!(
                "e_entry is 0x{entry:x} (strict sBPF v3 requires an 8-byte aligned address inside the .text segment 0x{:x}..0x{text_end:x})",
                text.p_vaddr
            ));
            }
        }
        Ok(issues)
    }

    let strict_v3_issues = if sbpf_version == SbpfVersion::V3 {
        strict_v3_issues(bytes)?
    } else {
        Vec::new()
    };

    // Section headers
    let mut raw_sections = Vec::new();
    if e_shnum > 0 && e_shentsize >= 64 {
        let sh_table_end = usize::try_from(e_shoff)
            .ok()
            .and_then(|o| o.checked_add(usize::from(e_shnum) * usize::from(e_shentsize)))
            .ok_or_else(|| ElfError::Malformed("section header table overflow".into()))?;
        if sh_table_end > bytes.len() {
            return Err(ElfError::Malformed(format!(
                "section header table ends at {sh_table_end}, beyond input length {}",
                bytes.len()
            )));
        }
        max_extent = max_extent.max(sh_table_end);
        let sh_base = usize::try_from(e_shoff).unwrap();
        for i in 0..usize::from(e_shnum) {
            let off = sh_base + i * usize::from(e_shentsize);
            let s = RawSection {
                sh_name: read_u32(bytes, off)?,
                sh_type: read_u32(bytes, off + 4)?,
                sh_flags: read_u64(bytes, off + 8)?,
                sh_addr: read_u64(bytes, off + 16)?,
                sh_offset: read_u64(bytes, off + 24)?,
                sh_size: read_u64(bytes, off + 32)?,
                sh_link: read_u32(bytes, off + 40)?,
                sh_entsize: read_u64(bytes, off + 56)?,
            };
            if s.sh_type != SHT_NOBITS {
                if let (Ok(so), Ok(ss)) = (usize::try_from(s.sh_offset), usize::try_from(s.sh_size))
                {
                    if let Some(end) = so.checked_add(ss) {
                        if end <= bytes.len() {
                            max_extent = max_extent.max(end);
                        }
                    }
                }
            }
            raw_sections.push(s);
        }
    }

    let shstrtab: &[u8] = raw_sections
        .get(usize::from(e_shstrndx))
        .and_then(|s| slice_checked(bytes, s.sh_offset, s.sh_size))
        .unwrap_or(&[]);

    let mut sections = Vec::with_capacity(raw_sections.len());
    let mut text_section_idx: Option<usize> = None;
    let mut dynsym_idx: Option<usize> = None;

    for (idx, rs) in raw_sections.iter().enumerate() {
        let name = read_cstr(shstrtab, rs.sh_name as usize);
        if name == ".text" {
            text_section_idx = Some(idx);
        }
        if rs.sh_type == SHT_DYNSYM && dynsym_idx.is_none() {
            dynsym_idx = Some(idx);
        }
        if idx > 0 {
            sections.push(ElfSection {
                name,
                sh_type: rs.sh_type,
                sh_type_name: section_type_name(rs.sh_type),
                flags: rs.sh_flags,
                addr: rs.sh_addr,
                offset: rs.sh_offset,
                size: rs.sh_size,
            });
        }
    }

    // Parse .dynsym + linked .dynstr
    let mut dynsyms: Vec<DynSym> = Vec::new();
    let mut dynsym_by_hash: BTreeMap<u32, String> = BTreeMap::new();
    if let Some(ds_idx) = dynsym_idx {
        let ds = &raw_sections[ds_idx];
        let strtab = raw_sections
            .get(ds.sh_link as usize)
            .and_then(|s| slice_checked(bytes, s.sh_offset, s.sh_size))
            .unwrap_or(&[]);
        let entsize = if ds.sh_entsize >= 24 {
            ds.sh_entsize as usize
        } else {
            24
        };
        if let Some(ds_bytes) = slice_checked(bytes, ds.sh_offset, ds.sh_size) {
            let count = ds_bytes.len() / entsize;
            for i in 0..count {
                let off = i * entsize;
                let st_name = u32::from_le_bytes(ds_bytes[off..off + 4].try_into().unwrap());
                let st_info = ds_bytes[off + 4];
                let st_shndx = u16::from_le_bytes(ds_bytes[off + 6..off + 8].try_into().unwrap());
                let name = if st_name != 0 {
                    read_cstr(strtab, st_name as usize)
                } else {
                    String::new()
                };
                let bind = st_info >> 4;
                let sym_type = st_info & 0xf;
                if st_shndx == SHN_UNDEF
                    && !name.is_empty()
                    && bind == STB_GLOBAL
                    && sym_type == STT_NOTYPE
                {
                    let h = hash_symbol_name(&name);
                    dynsym_by_hash.insert(h, name.clone());
                }
                dynsyms.push(DynSym {
                    name,
                    shndx: st_shndx,
                    bind,
                    sym_type,
                });
            }
        }
    }

    // Track syscall counts and dynsym presence keyed by 32-bit Murmur3 hash.
    struct Acc {
        name: Option<String>,
        category: SyscallCategory,
        call_sites: usize,
        in_dynsym: bool,
    }
    let mut found: BTreeMap<u32, Acc> = BTreeMap::new();

    for (&h, name) in &dynsym_by_hash {
        let cat = lookup_syscall_by_name(name).unwrap_or(SyscallCategory::Unknown);
        found.insert(
            h,
            Acc {
                name: Some(name.clone()),
                category: cat,
                call_sites: 0,
                in_dynsym: true,
            },
        );
    }

    // Parse .rel.dyn / SHT_REL relocations targeting call instructions.
    // Record both undefined-symbol syscall relocations and defined-symbol internal relocations
    // so we never misclassify an internal function call relocation as a syscall.
    let mut relocated_offsets: BTreeSet<u64> = BTreeSet::new();
    for rs in &raw_sections {
        if rs.sh_type != SHT_REL {
            continue;
        }
        let entsize = if rs.sh_entsize >= 16 {
            rs.sh_entsize as usize
        } else {
            16
        };
        let Some(rel_bytes) = slice_checked(bytes, rs.sh_offset, rs.sh_size) else {
            continue;
        };
        let count = rel_bytes.len() / entsize;
        for i in 0..count {
            let off = i * entsize;
            let r_offset = u64::from_le_bytes(rel_bytes[off..off + 8].try_into().unwrap());
            let r_info = u64::from_le_bytes(rel_bytes[off + 8..off + 16].try_into().unwrap());
            let r_type = (r_info & 0xffff_ffff) as u32;
            let r_sym = (r_info >> 32) as usize;
            if r_type != R_BPF_64_32 {
                continue;
            }
            relocated_offsets.insert(r_offset);
            if let Some(sym) = dynsyms.get(r_sym) {
                if sym.shndx == SHN_UNDEF
                    && !sym.name.is_empty()
                    && sym.bind == STB_GLOBAL
                    && sym.sym_type == STT_NOTYPE
                {
                    let h = hash_symbol_name(&sym.name);
                    let cat = lookup_syscall_by_name(&sym.name).unwrap_or(SyscallCategory::Unknown);
                    let entry = found.entry(h).or_insert(Acc {
                        name: Some(sym.name.clone()),
                        category: cat,
                        call_sites: 0,
                        in_dynsym: true,
                    });
                    entry.call_sites += 1;
                }
            }
        }
    }

    // Scan .text for direct sBPF syscall call instructions (opcode 0x85, src_reg == 0).
    let mut text_bytes = 0usize;
    if let Some(t_idx) = text_section_idx {
        let ts = &raw_sections[t_idx];
        text_bytes = usize::try_from(ts.sh_size).unwrap_or(0);
        if let Some(code) = slice_checked(bytes, ts.sh_offset, ts.sh_size) {
            for (idx, insn) in code.chunks_exact(8).enumerate() {
                if insn[0] != BPF_CALL_OPCODE {
                    continue;
                }
                let src_reg = insn[1] >> 4;
                if src_reg != 0 {
                    // src_reg == 1 is an internal BPF_PSEUDO_CALL.
                    continue;
                }
                let byte_off = (idx * 8) as u64;
                let vaddr = ts.sh_addr.wrapping_add(byte_off);
                let file_off = ts.sh_offset.wrapping_add(byte_off);
                if relocated_offsets.contains(&vaddr) || relocated_offsets.contains(&file_off) {
                    continue;
                }
                let imm = i32::from_le_bytes([insn[4], insn[5], insn[6], insn[7]]) as u32;
                if imm == 0 || imm == u32::MAX {
                    continue;
                }
                let (known_name, cat) = match lookup_syscall(imm) {
                    Some((n, c)) => (Some(n.to_string()), c),
                    None => (dynsym_by_hash.get(&imm).cloned(), SyscallCategory::Unknown),
                };
                let entry = found.entry(imm).or_insert(Acc {
                    name: known_name,
                    category: cat,
                    call_sites: 0,
                    in_dynsym: false,
                });
                entry.call_sites += 1;
            }
        }
    }

    let mut syscalls: Vec<SyscallInfo> = found
        .into_iter()
        .map(|(h, acc)| SyscallInfo {
            hash: format_hash(h),
            hash_u32: h,
            name: acc.name,
            category: acc.category,
            call_sites: acc.call_sites,
            in_dynsym: acc.in_dynsym,
        })
        .collect();
    syscalls.sort_by(|a, b| {
        a.category
            .cmp(&b.category)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.hash.cmp(&b.hash))
    });

    let cpi_capable = syscalls.iter().any(|s| s.category == SyscallCategory::Cpi);
    let uses_panic = syscalls
        .iter()
        .any(|s| s.category == SyscallCategory::Panic);
    let uses_crypto_syscalls = syscalls
        .iter()
        .any(|s| s.category == SyscallCategory::Crypto);
    let unknown_syscalls: Vec<String> = syscalls
        .iter()
        .filter(|s| s.category == SyscallCategory::Unknown)
        .map(|s| match &s.name {
            Some(n) => format!("{} ({})", s.hash, n),
            None => s.hash.clone(),
        })
        .collect();

    let elf_bytes = max_extent.min(bytes.len());
    let trailing_bytes = bytes.len().saturating_sub(elf_bytes);
    let trailing_all_zero = bytes[elf_bytes..].iter().all(|&b| b == 0);
    let elf_sha256 = sha256_hex(&bytes[..elf_bytes]);
    let hashes = dual_hash(bytes);

    Ok(ElfAnalysis {
        source: source.into(),
        programdata,
        slot,
        machine,
        machine_name,
        e_flags,
        sbpf_version,
        entry_point,
        strict_v3_issues,
        total_bytes: bytes.len(),
        elf_bytes,
        trailing_bytes,
        trailing_all_zero,
        elf_sha256,
        hashes,
        text_bytes,
        sections,
        capabilities: ElfCapabilities {
            cpi_capable,
            uses_panic,
            uses_crypto_syscalls,
            unknown_syscalls,
        },
        post_quantum: crate::post_quantum::classify_elf_bytes(&syscalls, true, bytes),
        syscalls,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal valid little-endian ELF64 sBPF binary with .text and .shstrtab.
    fn minimal_sbpf_elf(flags: u32, text: &[u8], trailing_zeros: usize) -> Vec<u8> {
        let shstrtab = b"\0.text\0.shstrtab\0";
        let text_off: usize = 64;
        let shstr_off: usize = text_off + text.len();
        let shoff: usize = (shstr_off + shstrtab.len() + 7) & !7;

        let mut buf = vec![0u8; shoff + 3 * 64 + trailing_zeros];
        // ELF64 header
        buf[0..4].copy_from_slice(ELF_MAGIC);
        buf[4] = ELFCLASS64;
        buf[5] = ELFDATA2LSB;
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        buf[18..20].copy_from_slice(&EM_SBPF.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        buf[48..52].copy_from_slice(&flags.to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        buf[60..62].copy_from_slice(&3u16.to_le_bytes()); // e_shnum
        buf[62..64].copy_from_slice(&2u16.to_le_bytes()); // e_shstrndx

        buf[text_off..text_off + text.len()].copy_from_slice(text);
        buf[shstr_off..shstr_off + shstrtab.len()].copy_from_slice(shstrtab);

        // Section 1: .text
        let s1 = shoff + 64;
        buf[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes()); // ".text"
        buf[s1 + 4..s1 + 8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
        buf[s1 + 24..s1 + 32].copy_from_slice(&(text_off as u64).to_le_bytes());
        buf[s1 + 32..s1 + 40].copy_from_slice(&(text.len() as u64).to_le_bytes());

        // Section 2: .shstrtab
        let s2 = shoff + 128;
        buf[s2..s2 + 4].copy_from_slice(&7u32.to_le_bytes()); // ".shstrtab"
        buf[s2 + 4..s2 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
        buf[s2 + 24..s2 + 32].copy_from_slice(&(shstr_off as u64).to_le_bytes());
        buf[s2 + 32..s2 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());

        buf
    }

    fn call_insn(imm: u32) -> [u8; 8] {
        let mut insn = [0u8; 8];
        insn[0] = BPF_CALL_OPCODE;
        insn[4..8].copy_from_slice(&imm.to_le_bytes());
        insn
    }

    #[test]
    fn parses_sbpf_calls_and_capabilities() {
        let mut text = Vec::new();
        text.extend_from_slice(&call_insn(hash_symbol_name("sol_invoke_signed_rust")));
        text.extend_from_slice(&call_insn(hash_symbol_name("sol_sha256")));
        text.extend_from_slice(&call_insn(hash_symbol_name("sol_panic_")));
        // Internal call (src_reg == 1) should be ignored
        let mut internal = call_insn(0x1234_5678);
        internal[1] = 0x10;
        text.extend_from_slice(&internal);

        let elf = minimal_sbpf_elf(3, &text, 32);
        let analysis = analyze_elf(&elf, "synthetic.so", None, None).unwrap();

        assert_eq!(analysis.sbpf_version, SbpfVersion::V3);
        assert_eq!(analysis.text_bytes, 32);
        assert_eq!(analysis.trailing_bytes, 32);
        assert!(analysis.trailing_all_zero);
        assert!(analysis.capabilities.cpi_capable);
        assert!(analysis.capabilities.uses_panic);
        assert!(analysis.capabilities.uses_crypto_syscalls);
        assert!(analysis.capabilities.unknown_syscalls.is_empty());
        assert_eq!(analysis.syscalls.len(), 3);
    }

    #[test]
    fn rejects_non_elf() {
        assert_eq!(
            analyze_elf(b"not an elf", "bad", None, None).unwrap_err(),
            ElfError::TooShort(10)
        );
        let bad = vec![0u8; 64];
        assert_eq!(
            analyze_elf(&bad, "bad", None, None).unwrap_err(),
            ElfError::BadMagic
        );
    }

    #[test]
    fn flags_non_strict_v3_headers_and_accepts_v0_v2() {
        let text = call_insn(hash_symbol_name("sol_log_"));
        let non_strict_v3 = minimal_sbpf_elf(3, &text, 0);
        let a3 = analyze_elf(&non_strict_v3, "non_strict_v3.so", None, None).unwrap();
        assert_eq!(a3.sbpf_version, SbpfVersion::V3);
        assert!(
            !a3.strict_v3_issues.is_empty(),
            "non-strict v3 ELF must report strict_v3_issues"
        );
        assert!(a3.strict_v3_issues.iter().any(|i| i.contains("EM_BPF")));

        // v0..v2 do not trigger strict v3 checks.
        for flags in [0u32, 1, 2] {
            let legacy = minimal_sbpf_elf(flags, &text, 0);
            let al = analyze_elf(&legacy, "legacy.so", None, None).unwrap();
            assert!(al.strict_v3_issues.is_empty());
        }
    }
}
