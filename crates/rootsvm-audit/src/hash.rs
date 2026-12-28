//! Dual SHA-256 of the ProgramData ELF region.

use serde::Serialize;
use sha2::{Digest, Sha256};

/// SHA-256 digests of the ELF bytes stored in a ProgramData account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DualHash {
    /// SHA-256 of the full `programdata[45..]` region, including trailing zero padding.
    pub padded_sha256: String,
    /// Length in bytes of the full `programdata[45..]` region.
    pub padded_len: usize,
    /// SHA-256 of `programdata[45..]` with trailing `0x00` bytes removed.
    pub stripped_sha256: String,
    /// Length in bytes after trailing `0x00` bytes are removed.
    pub stripped_len: usize,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Computes the padded and stripped SHA-256 of an ELF region.
pub fn dual_hash(elf_region: &[u8]) -> DualHash {
    let stripped_len = elf_region
        .iter()
        .rposition(|b| *b != 0)
        .map(|i| i + 1)
        .unwrap_or(0);
    DualHash {
        padded_sha256: sha256_hex(elf_region),
        padded_len: elf_region.len(),
        stripped_sha256: sha256_hex(&elf_region[..stripped_len]),
        stripped_len,
    }
}

/// Result of comparing an expected hash with the dual hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HashMatch {
    /// The expected hash equals the padded SHA-256.
    Padded,
    /// The expected hash equals the stripped SHA-256.
    Stripped,
    /// The expected hash equals both (the ELF region has no trailing zero bytes).
    Both,
    /// The expected hash equals neither digest.
    Neither,
}

impl HashMatch {
    pub fn matched(self) -> bool {
        !matches!(self, HashMatch::Neither)
    }

    pub fn label(self) -> &'static str {
        match self {
            HashMatch::Padded => "matches padded SHA-256",
            HashMatch::Stripped => "matches stripped SHA-256",
            HashMatch::Both => "matches padded and stripped SHA-256",
            HashMatch::Neither => "matches neither padded nor stripped SHA-256",
        }
    }
}

/// Normalizes a hex digest: trims whitespace, strips an optional `0x` prefix, lowercases.
pub fn normalize_hex(s: &str) -> Result<String, String> {
    let t = s.trim();
    let t = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t);
    if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "expected a 64-character hex SHA-256 digest, got '{s}'"
        ));
    }
    Ok(t.to_ascii_lowercase())
}

/// Compares an expected hex digest against the dual hashes.
pub fn compare_expected(expected_hex: &str, hashes: &DualHash) -> Result<HashMatch, String> {
    let e = normalize_hex(expected_hex)?;
    let padded = e == hashes.padded_sha256;
    let stripped = e == hashes.stripped_sha256;
    Ok(match (padded, stripped) {
        (true, true) => HashMatch::Both,
        (true, false) => HashMatch::Padded,
        (false, true) => HashMatch::Stripped,
        (false, false) => HashMatch::Neither,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padded_and_stripped_differ_with_trailing_zeros() {
        let mut data = b"\x7fELF-program-bytes".to_vec();
        let stripped_expected = sha256_hex(&data);
        data.extend_from_slice(&[0u8; 16]);
        let h = dual_hash(&data);
        assert_eq!(h.padded_len, data.len());
        assert_eq!(h.stripped_len, data.len() - 16);
        assert_eq!(h.padded_sha256, sha256_hex(&data));
        assert_eq!(h.stripped_sha256, stripped_expected);
        assert_ne!(h.padded_sha256, h.stripped_sha256);
        assert_eq!(
            compare_expected(&h.padded_sha256, &h).unwrap(),
            HashMatch::Padded
        );
        assert_eq!(
            compare_expected(&h.stripped_sha256.to_uppercase(), &h).unwrap(),
            HashMatch::Stripped
        );
        assert_eq!(
            compare_expected(&"00".repeat(32), &h).unwrap(),
            HashMatch::Neither
        );
    }

    #[test]
    fn no_trailing_zeros_gives_equal_digests() {
        let h = dual_hash(b"abc");
        assert_eq!(h.padded_sha256, h.stripped_sha256);
        assert_eq!(
            compare_expected(&format!("0x{}", h.padded_sha256), &h).unwrap(),
            HashMatch::Both
        );
    }

    #[test]
    fn all_zero_region_strips_to_empty() {
        let h = dual_hash(&[0u8; 8]);
        assert_eq!(h.stripped_len, 0);
        assert_eq!(h.stripped_sha256, sha256_hex(&[]));
    }

    #[test]
    fn rejects_malformed_expected_hash() {
        let h = dual_hash(b"abc");
        assert!(compare_expected("xyz", &h).is_err());
        assert!(normalize_hex(&"g".repeat(64)).is_err());
    }
}
