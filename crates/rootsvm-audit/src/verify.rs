//! Local `.so` vs on-chain `ProgramData` build verification.

use crate::elf::ElfSummary;
use crate::hash::DualHash;
use crate::loader::UpgradeAuthority;
use crate::pubkey::Pubkey;
use serde::Serialize;

/// Comparison outcome between a local `.so` binary and an on-chain `ProgramData` account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum BuildMatchStatus {
    /// Local bytes match the on-chain ELF exactly (either full padded ProgramData or exact ELF extent with zero trailing padding).
    ExactElfMatch,
    /// Trailing-zero-stripped SHA-256 digests match, though byte lengths or trailing padding differ.
    StrippedMatch,
    /// Local build does not match the deployed on-chain ELF.
    Mismatch,
}

impl BuildMatchStatus {
    pub fn label(self) -> &'static str {
        match self {
            BuildMatchStatus::ExactElfMatch => "ExactElfMatch",
            BuildMatchStatus::StrippedMatch => "StrippedMatch",
            BuildMatchStatus::Mismatch => "Mismatch",
        }
    }

    pub fn matched(self) -> bool {
        !matches!(self, BuildMatchStatus::Mismatch)
    }
}

/// Whether a Lean Client receipt's `build_hash` matches the local build's hashes.
#[derive(Debug, Clone, Serialize)]
pub struct ReceiptBuildMatch {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_hash: Option<String>,
    pub matches_local: bool,
}

/// Structured result of `rootsvm verify-build`.
#[derive(Debug, Clone, Serialize)]
pub struct VerifyBuildReport {
    pub tool: String,
    pub version: String,
    pub rpc_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot: Option<u64>,
    pub program: Pubkey,
    pub programdata: Pubkey,
    pub local_path: String,
    pub status: BuildMatchStatus,
    pub upgrade_authority: UpgradeAuthority,
    pub last_deploy_slot: u64,
    pub local_bytes: usize,
    pub onchain_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub onchain_elf_bytes: Option<usize>,
    pub local_hashes: DualHash,
    pub onchain_hashes: DualHash,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_diff_offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_byte: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub onchain_byte: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_elf: Option<ElfSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub onchain_elf: Option<ElfSummary>,
    pub lean_receipts_checked: usize,
    pub lean_receipts_matching_local: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lean_receipt_matches: Vec<ReceiptBuildMatch>,
}

/// Compares local `.so` bytes against on-chain `ProgramData` ELF bytes.
pub fn compare_build_bytes(
    local: &[u8],
    onchain: &[u8],
    onchain_elf_bytes: Option<usize>,
    local_hashes: &DualHash,
    onchain_hashes: &DualHash,
) -> (BuildMatchStatus, Option<usize>, Option<u8>, Option<u8>) {
    if local == onchain {
        return (BuildMatchStatus::ExactElfMatch, None, None, None);
    }
    if let Some(elf_len) = onchain_elf_bytes {
        if elf_len <= onchain.len()
            && local == &onchain[..elf_len]
            && onchain[elf_len..].iter().all(|&b| b == 0)
        {
            return (BuildMatchStatus::ExactElfMatch, None, None, None);
        }
    }
    if local_hashes.stripped_sha256 == onchain_hashes.stripped_sha256 {
        return (BuildMatchStatus::StrippedMatch, None, None, None);
    }

    let min_len = local.len().min(onchain.len());
    for i in 0..min_len {
        if local[i] != onchain[i] {
            return (
                BuildMatchStatus::Mismatch,
                Some(i),
                Some(local[i]),
                Some(onchain[i]),
            );
        }
    }
    (
        BuildMatchStatus::Mismatch,
        Some(min_len),
        local.get(min_len).copied(),
        onchain.get(min_len).copied(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::dual_hash;

    #[test]
    fn exact_match_against_padded_onchain_programdata() {
        let local = b"\x7fELF-binary-body".to_vec();
        let mut onchain = local.clone();
        onchain.extend_from_slice(&[0u8; 64]);
        let lh = dual_hash(&local);
        let oh = dual_hash(&onchain);
        let (status, diff, _, _) =
            compare_build_bytes(&local, &onchain, Some(local.len()), &lh, &oh);
        assert_eq!(status, BuildMatchStatus::ExactElfMatch);
        assert_eq!(diff, None);
    }

    #[test]
    fn stripped_match_when_padding_differs() {
        let mut local = b"\x7fELF-binary-body".to_vec();
        local.extend_from_slice(&[0u8; 4]);
        let mut onchain = b"\x7fELF-binary-body".to_vec();
        onchain.extend_from_slice(&[0u8; 16]);
        let lh = dual_hash(&local);
        let oh = dual_hash(&onchain);
        let (status, diff, _, _) = compare_build_bytes(&local, &onchain, None, &lh, &oh);
        assert_eq!(status, BuildMatchStatus::StrippedMatch);
        assert_eq!(diff, None);
    }

    #[test]
    fn mismatch_reports_first_differing_offset() {
        let local = b"\x7fELF-binary-body".to_vec();
        let mut onchain = local.clone();
        onchain[7] ^= 0x01;
        let lh = dual_hash(&local);
        let oh = dual_hash(&onchain);
        let (status, diff, lb, ob) =
            compare_build_bytes(&local, &onchain, Some(local.len()), &lh, &oh);
        assert_eq!(status, BuildMatchStatus::Mismatch);
        assert_eq!(diff, Some(7));
        assert_eq!(lb, Some(local[7]));
        assert_eq!(ob, Some(onchain[7]));
    }
}
