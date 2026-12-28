//! Solana sBPF syscall hashing (Murmur3 32-bit, seed 0) and symbol lookup.

use serde::Serialize;

/// Functional category of a Solana sBPF syscall.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SyscallCategory {
    Cpi,
    Panic,
    Logging,
    Pda,
    Crypto,
    Sysvar,
    Memory,
    Runtime,
    Unknown,
}

impl SyscallCategory {
    pub fn label(self) -> &'static str {
        match self {
            SyscallCategory::Cpi => "cpi",
            SyscallCategory::Panic => "panic",
            SyscallCategory::Logging => "logging",
            SyscallCategory::Pda => "pda",
            SyscallCategory::Crypto => "crypto",
            SyscallCategory::Sysvar => "sysvar",
            SyscallCategory::Memory => "memory",
            SyscallCategory::Runtime => "runtime",
            SyscallCategory::Unknown => "unknown",
        }
    }
}

/// Known Solana sBPF syscalls and their categories.
pub const KNOWN_SYSCALLS: &[(&str, SyscallCategory)] = &[
    // Panic / abort
    ("abort", SyscallCategory::Panic),
    ("sol_panic_", SyscallCategory::Panic),
    // Logging
    ("sol_log_", SyscallCategory::Logging),
    ("sol_log_64_", SyscallCategory::Logging),
    ("sol_log_compute_units_", SyscallCategory::Logging),
    ("sol_log_pubkey", SyscallCategory::Logging),
    ("sol_log_data", SyscallCategory::Logging),
    // Program-derived addresses
    ("sol_create_program_address", SyscallCategory::Pda),
    ("sol_try_find_program_address", SyscallCategory::Pda),
    // Cryptography
    ("sol_sha256", SyscallCategory::Crypto),
    ("sol_sha512", SyscallCategory::Crypto),
    ("sol_keccak256", SyscallCategory::Crypto),
    ("sol_blake3", SyscallCategory::Crypto),
    ("sol_secp256k1_recover", SyscallCategory::Crypto),
    ("sol_curve_validate_point", SyscallCategory::Crypto),
    ("sol_curve_group_op", SyscallCategory::Crypto),
    ("sol_curve_multiscalar_mul", SyscallCategory::Crypto),
    ("sol_curve_pairing_map", SyscallCategory::Crypto),
    ("sol_alt_bn128_group_op", SyscallCategory::Crypto),
    ("sol_alt_bn128_compression", SyscallCategory::Crypto),
    ("sol_poseidon", SyscallCategory::Crypto),
    // SIMD-0579 Keccak-p[1600] permutation (SHA-3 / SHAKE sponge primitive).
    ("sol_keccak_p1600", SyscallCategory::Crypto),
    // Additional elliptic-curve syscalls.
    ("sol_alt_bn128_addition", SyscallCategory::Crypto),
    ("sol_alt_bn128_multiplication", SyscallCategory::Crypto),
    ("sol_alt_bn128_pairing", SyscallCategory::Crypto),
    ("sol_curve_decompress", SyscallCategory::Crypto),
    ("sol_big_mod_exp", SyscallCategory::Crypto),
    // Sysvars
    ("sol_get_clock_sysvar", SyscallCategory::Sysvar),
    ("sol_get_epoch_schedule_sysvar", SyscallCategory::Sysvar),
    ("sol_get_fees_sysvar", SyscallCategory::Sysvar),
    ("sol_get_rent_sysvar", SyscallCategory::Sysvar),
    ("sol_get_last_restart_slot", SyscallCategory::Sysvar),
    ("sol_get_epoch_rewards_sysvar", SyscallCategory::Sysvar),
    ("sol_get_epoch_stake", SyscallCategory::Sysvar),
    ("sol_get_sysvar", SyscallCategory::Sysvar),
    // Memory
    ("sol_memcpy_", SyscallCategory::Memory),
    ("sol_memmove_", SyscallCategory::Memory),
    ("sol_memcmp_", SyscallCategory::Memory),
    ("sol_memset_", SyscallCategory::Memory),
    // Cross-program invocation
    ("sol_invoke_signed_c", SyscallCategory::Cpi),
    ("sol_invoke_signed_rust", SyscallCategory::Cpi),
    // Runtime / return data / stack / compute
    ("sol_alloc_free_", SyscallCategory::Runtime),
    ("sol_set_return_data", SyscallCategory::Runtime),
    ("sol_get_return_data", SyscallCategory::Runtime),
    ("sol_get_stack_height", SyscallCategory::Runtime),
    (
        "sol_get_processed_sibling_instruction",
        SyscallCategory::Runtime,
    ),
    ("sol_remaining_compute_units", SyscallCategory::Runtime),
];

/// Standard 32-bit MurmurHash3 (x86_32) matching `solana_rbpf::ebpf::hash_symbol_name`.
pub fn murmur3_32(bytes: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;

    let mut h1 = seed;
    let len = bytes.len();
    let nblocks = len / 4;

    for i in 0..nblocks {
        let base = i * 4;
        let mut k1 = u32::from_le_bytes([
            bytes[base],
            bytes[base + 1],
            bytes[base + 2],
            bytes[base + 3],
        ]);
        k1 = k1.wrapping_mul(C1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(C2);

        h1 ^= k1;
        h1 = h1.rotate_left(13);
        h1 = h1.wrapping_mul(5).wrapping_add(0xe654_6b64);
    }

    let tail = &bytes[nblocks * 4..];
    let mut k1: u32 = 0;
    match tail.len() {
        3 => {
            k1 ^= (tail[2] as u32) << 16;
            k1 ^= (tail[1] as u32) << 8;
            k1 ^= tail[0] as u32;
            k1 = k1.wrapping_mul(C1);
            k1 = k1.rotate_left(15);
            k1 = k1.wrapping_mul(C2);
            h1 ^= k1;
        }
        2 => {
            k1 ^= (tail[1] as u32) << 8;
            k1 ^= tail[0] as u32;
            k1 = k1.wrapping_mul(C1);
            k1 = k1.rotate_left(15);
            k1 = k1.wrapping_mul(C2);
            h1 ^= k1;
        }
        1 => {
            k1 ^= tail[0] as u32;
            k1 = k1.wrapping_mul(C1);
            k1 = k1.rotate_left(15);
            k1 = k1.wrapping_mul(C2);
            h1 ^= k1;
        }
        _ => {}
    }

    h1 ^= len as u32;
    h1 ^= h1 >> 16;
    h1 = h1.wrapping_mul(0x85eb_ca6b);
    h1 ^= h1 >> 13;
    h1 = h1.wrapping_mul(0xc2b2_ae35);
    h1 ^= h1 >> 16;
    h1
}

/// Computes Solana's sBPF syscall hash for a symbol name.
pub fn hash_symbol_name(name: &str) -> u32 {
    murmur3_32(name.as_bytes(), 0)
}

/// Formats a 32-bit syscall hash as lowercase `0x00000000`.
pub fn format_hash(hash: u32) -> String {
    format!("0x{hash:08x}")
}

/// Looks up a Solana syscall name and category by its 32-bit Murmur3 hash.
pub fn lookup_syscall(hash: u32) -> Option<(&'static str, SyscallCategory)> {
    KNOWN_SYSCALLS
        .iter()
        .find(|(name, _)| hash_symbol_name(name) == hash)
        .copied()
}

/// Looks up a known Solana syscall's category by exact symbol name.
pub fn lookup_syscall_by_name(name: &str) -> Option<SyscallCategory> {
    KNOWN_SYSCALLS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, cat)| *cat)
}

/// One decoded syscall entry inside an `UNMODELLED_SYSCALL` receipt flag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DecodedSyscallRef {
    pub hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub syscall: Option<String>,
    pub category: SyscallCategory,
}

/// Decoded representation of a Lean Client `UNMODELLED_SYSCALL:0x...` receipt flag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DecodedFlag {
    pub raw: String,
    pub syscalls: Vec<DecodedSyscallRef>,
}

/// Decodes a Lean Client `UNMODELLED_SYSCALL:0x...[,0x...]` flag into its Solana syscall names.
///
/// Supports both single-hash flags and comma-separated hash lists.
/// Returns `None` for flags that are not `UNMODELLED_SYSCALL` flags.
pub fn decode_unmodelled_syscall_flag(flag: &str) -> Option<DecodedFlag> {
    let rest = flag.strip_prefix("UNMODELLED_SYSCALL")?;
    let mut syscalls = Vec::new();
    if let Some(list) = rest.strip_prefix(':') {
        for token in list.split(',') {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            let hex_str = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .unwrap_or(trimmed);
            if let Ok(val) = u32::from_str_radix(hex_str, 16) {
                let (syscall, category) = match lookup_syscall(val) {
                    Some((name, cat)) => (Some(name.to_string()), cat),
                    None => (None, SyscallCategory::Unknown),
                };
                syscalls.push(DecodedSyscallRef {
                    hash: format_hash(val),
                    syscall,
                    category,
                });
            }
        }
    }
    Some(DecodedFlag {
        raw: flag.to_string(),
        syscalls,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn murmur3_known_solana_syscalls() {
        let cases = [
            (0x4850_4a38, "sol_try_find_program_address"),
            (0x6860_93bb, "sol_panic_"),
            (0xd744_9092, "sol_invoke_signed_rust"),
            (0xbf71_88f6, "sol_get_rent_sysvar"),
            (0xb6fc_1a11, "abort"),
            (0x8553_2d94, "sol_get_stack_height"),
            (0x4343_71f8, "sol_memmove_"),
        ];
        for (expected_hash, name) in cases {
            assert_eq!(
                hash_symbol_name(name),
                expected_hash,
                "hash mismatch for {name}"
            );
            let (found, _) = lookup_syscall(expected_hash).expect("should resolve");
            assert_eq!(found, name);
        }
    }

    #[test]
    fn no_hash_collisions_in_known_syscalls() {
        let mut seen = BTreeMap::new();
        for &(name, _) in KNOWN_SYSCALLS {
            let h = hash_symbol_name(name);
            if let Some(prev) = seen.insert(h, name) {
                panic!("hash collision between {prev} and {name}: 0x{h:08x}");
            }
        }
    }

    #[test]
    fn decodes_single_and_comma_separated_unmodelled_syscall_flags() {
        let single = decode_unmodelled_syscall_flag("UNMODELLED_SYSCALL:0xd7449092").unwrap();
        assert_eq!(single.syscalls.len(), 1);
        assert_eq!(single.syscalls[0].hash, "0xd7449092");
        assert_eq!(
            single.syscalls[0].syscall.as_deref(),
            Some("sol_invoke_signed_rust")
        );
        assert_eq!(single.syscalls[0].category, SyscallCategory::Cpi);

        let multi = decode_unmodelled_syscall_flag(
            "UNMODELLED_SYSCALL:0x48504a38,0x686093bb,0xd7449092,0xbf7188f6,0xb6fc1a11",
        )
        .unwrap();
        let names: Vec<Option<&str>> = multi
            .syscalls
            .iter()
            .map(|s| s.syscall.as_deref())
            .collect();
        assert_eq!(
            names,
            vec![
                Some("sol_try_find_program_address"),
                Some("sol_panic_"),
                Some("sol_invoke_signed_rust"),
                Some("sol_get_rent_sysvar"),
                Some("abort"),
            ]
        );

        let unknown = decode_unmodelled_syscall_flag("UNMODELLED_SYSCALL:0xdeadbeef").unwrap();
        assert_eq!(unknown.syscalls.len(), 1);
        assert_eq!(unknown.syscalls[0].syscall, None);
        assert_eq!(unknown.syscalls[0].category, SyscallCategory::Unknown);

        assert!(decode_unmodelled_syscall_flag("OTHER_FLAG").is_none());
    }
}
