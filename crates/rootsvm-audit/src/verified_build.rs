//! Published verified-build hash checks.
//!
//! Looks up the OtterSec `solana-verify` status for a program and, when no
//! OtterSec verified build exists, the build hashes recorded on attributed
//! Lean Client receipts. Every published hash is compared against the
//! SHA-256 digests computed locally from the live ProgramData bytes.

use crate::hash::{normalize_hex, sha256_hex, DualHash};
use crate::lean::{LeanLookup, Receipt};
use crate::pubkey::Pubkey;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Default OtterSec verified programs API base URL.
pub const DEFAULT_OSEC_API_URL: &str = "https://verify.osec.io";

/// Source label for OtterSec `solana-verify` verified builds.
pub const SOURCE_SOLANA_VERIFY: &str = "solana-verify (OtterSec)";
/// Source label for Lean Client receipt build hashes.
pub const SOURCE_LEAN_RECEIPT: &str = "Lean Client receipt";

/// Response body of `GET /status/<program_id>` on the OtterSec API.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsecStatus {
    #[serde(default)]
    pub is_verified: bool,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub on_chain_hash: Option<String>,
    #[serde(default)]
    pub executable_hash: Option<String>,
    #[serde(default)]
    pub repo_url: Option<String>,
    #[serde(default)]
    pub commit: Option<String>,
    #[serde(default)]
    pub last_verified_at: Option<String>,
    #[serde(default)]
    pub is_frozen: Option<bool>,
    #[serde(default)]
    pub is_closed: Option<bool>,
}

fn clean(value: &Option<String>) -> Option<String> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "None" && *s != "null")
        .map(str::to_string)
}

fn clean_hash(value: &Option<String>) -> Option<String> {
    clean(value).and_then(|s| normalize_hex(&s).ok())
}

impl OsecStatus {
    /// The verified build hash recorded by OtterSec, when present.
    pub fn verified_hash(&self) -> Option<String> {
        clean_hash(&self.executable_hash)
    }

    /// The on-chain hash reported by OtterSec, when present.
    pub fn chain_hash(&self) -> Option<String> {
        clean_hash(&self.on_chain_hash)
    }

    /// Repository URL, ignoring empty placeholders.
    pub fn repository(&self) -> Option<String> {
        clean(&self.repo_url).filter(|s| s.starts_with("https://") || s.starts_with("http://"))
    }

    /// Commit hash, ignoring empty placeholders and the literal `None`.
    pub fn commit_hash(&self) -> Option<String> {
        clean(&self.commit).filter(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    }

    /// Last verification timestamp, when present.
    pub fn verified_at(&self) -> Option<String> {
        clean(&self.last_verified_at)
    }

    /// Whether OtterSec records a verified build for this program.
    pub fn has_verified_build(&self) -> bool {
        self.is_verified || self.verified_hash().is_some()
    }
}

/// Read-only client for the OtterSec verified programs API.
pub struct OsecClient {
    base: String,
    agent: ureq::Agent,
}

impl OsecClient {
    pub fn new(base: impl Into<String>) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(20))
            .user_agent(concat!("rootsvm/", env!("CARGO_PKG_VERSION")))
            .build();
        OsecClient {
            base: base.into().trim_end_matches('/').to_string(),
            agent,
        }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    /// Fetches the verification status. `Err` carries a short reason.
    pub fn status(&self, program: &Pubkey) -> Result<OsecStatus, String> {
        let url = format!("{}/status/{}", self.base, program);
        match self.agent.get(&url).call() {
            Ok(resp) => resp
                .into_json::<OsecStatus>()
                .map_err(|e| format!("invalid JSON from {url}: {e}")),
            Err(ureq::Error::Status(code, _)) => Err(format!("{url} returned HTTP {code}")),
            Err(e) => Err(format!("request to {url} failed: {e}")),
        }
    }
}

/// Outcome of the verified-build check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifiedBuildStatus {
    /// A published verified-build hash equals a digest of the live ProgramData bytes.
    Match,
    /// A published verified-build hash differs from every digest of the live ProgramData bytes.
    Mismatch,
    /// The lookup ran and no published verified build was found.
    Unverified,
    /// The OtterSec lookup could not be completed.
    Unavailable,
}

/// Which locally computed digest a published hash equals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestKind {
    Padded,
    Stripped,
    ElfExtent,
    PaddedAndStripped,
}

impl DigestKind {
    pub fn label(self) -> &'static str {
        match self {
            DigestKind::Padded => "padded SHA-256",
            DigestKind::Stripped => "stripped SHA-256",
            DigestKind::ElfExtent => "ELF extent SHA-256",
            DigestKind::PaddedAndStripped => "padded and stripped SHA-256",
        }
    }
}

/// Locally computed digests of the live ProgramData ELF region.
#[derive(Debug, Clone)]
pub struct LiveDigests {
    pub padded_sha256: String,
    pub stripped_sha256: String,
    pub elf_extent_sha256: Option<String>,
}

impl LiveDigests {
    pub fn new(hashes: &DualHash, elf_region: &[u8], elf_bytes: Option<usize>) -> Self {
        let elf_extent_sha256 = elf_bytes
            .filter(|n| *n <= elf_region.len())
            .map(|n| sha256_hex(&elf_region[..n]));
        LiveDigests {
            padded_sha256: hashes.padded_sha256.clone(),
            stripped_sha256: hashes.stripped_sha256.clone(),
            elf_extent_sha256,
        }
    }

    /// Returns the digest that `hash` equals, if any.
    pub fn matching(&self, hash: &str) -> Option<DigestKind> {
        let h = normalize_hex(hash).ok()?;
        let padded = h == self.padded_sha256;
        let stripped = h == self.stripped_sha256;
        match (padded, stripped) {
            (true, true) => Some(DigestKind::PaddedAndStripped),
            (true, false) => Some(DigestKind::Padded),
            (false, true) => Some(DigestKind::Stripped),
            (false, false) => {
                if self.elf_extent_sha256.as_deref() == Some(h.as_str()) {
                    Some(DigestKind::ElfExtent)
                } else {
                    None
                }
            }
        }
    }
}

/// A Lean Client receipt build hash considered by the check.
#[derive(Debug, Clone, Serialize)]
pub struct LeanReceiptHash {
    pub receipt_id: String,
    pub build_hash: String,
    pub matches_live: bool,
}

/// OtterSec fields recorded alongside the check.
#[derive(Debug, Clone, Serialize)]
pub struct OsecRecord {
    pub api_url: String,
    pub is_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_chain_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable_hash: Option<String>,
    /// Digest of the live ProgramData bytes equal to `on_chain_hash`, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_chain_hash_matches: Option<DigestKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_verified_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Result of checking published verified-build hashes for one program.
#[derive(Debug, Clone, Serialize)]
pub struct VerifiedBuildCheck {
    pub status: VerifiedBuildStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Published hash that was compared with the live ProgramData bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_hash: Option<String>,
    /// Live digest equal to `verified_hash`, when the status is `match`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_digest: Option<DigestKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_verified_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub osec: Option<OsecRecord>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lean_receipt_hashes: Vec<LeanReceiptHash>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

fn lean_hashes(lean: Option<&LeanLookup>, live: &LiveDigests) -> Vec<LeanReceiptHash> {
    let Some(lookup) = lean else {
        return Vec::new();
    };
    let mut out: Vec<LeanReceiptHash> = Vec::new();
    for r in lookup.receipts.iter().filter(|r: &&Receipt| r.accepted) {
        let Some(bh) = r.build_hash.as_deref().and_then(|h| normalize_hex(h).ok()) else {
            continue;
        };
        if out.iter().any(|x| x.build_hash == bh) {
            if let Some(existing) = out.iter_mut().find(|x| x.build_hash == bh) {
                if existing.receipt_id.is_empty() {
                    existing.receipt_id = r.id.clone();
                }
            }
            continue;
        }
        out.push(LeanReceiptHash {
            receipt_id: r.id.clone(),
            build_hash: bh.clone(),
            matches_live: live.matching(&bh).is_some(),
        });
    }
    out
}

/// Evaluates the verified-build status from an OtterSec lookup and Lean Client receipts.
///
/// `osec` is `Err` when the OtterSec lookup failed.
pub fn evaluate(
    osec_api_url: &str,
    osec: Result<OsecStatus, String>,
    lean: Option<&LeanLookup>,
    live: &LiveDigests,
) -> VerifiedBuildCheck {
    let lean_receipt_hashes = lean_hashes(lean, live);
    let mut check = VerifiedBuildCheck {
        status: VerifiedBuildStatus::Unverified,
        source: None,
        verified_hash: None,
        matched_digest: None,
        repo_url: None,
        commit: None,
        last_verified_at: None,
        receipt_id: None,
        osec: None,
        lean_receipt_hashes,
        note: None,
    };

    let osec_failed = match osec {
        Ok(status) => {
            let record = OsecRecord {
                api_url: osec_api_url.to_string(),
                is_verified: status.is_verified,
                on_chain_hash: status.chain_hash(),
                executable_hash: status.verified_hash(),
                on_chain_hash_matches: status.chain_hash().and_then(|h| live.matching(&h)),
                repo_url: status.repository(),
                commit: status.commit_hash(),
                last_verified_at: status.verified_at(),
                message: clean(&status.message),
            };
            if status.has_verified_build() {
                let hash = status.verified_hash().or_else(|| status.chain_hash());
                check.source = Some(SOURCE_SOLANA_VERIFY.into());
                check.repo_url = record.repo_url.clone();
                check.commit = record.commit.clone();
                check.last_verified_at = record.last_verified_at.clone();
                match hash {
                    Some(h) => {
                        let matched = live.matching(&h);
                        check.status = if matched.is_some() {
                            VerifiedBuildStatus::Match
                        } else {
                            VerifiedBuildStatus::Mismatch
                        };
                        check.matched_digest = matched;
                        check.verified_hash = Some(h);
                        if !status.is_verified && matched.is_none() {
                            check.note = Some(
                                "OtterSec records a verified build hash, and its status is not verified for the current on-chain bytes".into(),
                            );
                        }
                    }
                    None => {
                        check.status = VerifiedBuildStatus::Unavailable;
                        check.note = Some(
                            "OtterSec reports a verified build without a usable build hash".into(),
                        );
                    }
                }
                check.osec = Some(record);
                return check;
            }
            check.osec = Some(record);
            false
        }
        Err(reason) => {
            check.note = Some(reason);
            true
        }
    };

    if let Some(hit) = check.lean_receipt_hashes.iter().find(|x| x.matches_live) {
        check.status = VerifiedBuildStatus::Match;
        check.source = Some(SOURCE_LEAN_RECEIPT.into());
        check.matched_digest = live.matching(&hit.build_hash);
        check.verified_hash = Some(hit.build_hash.clone());
        check.receipt_id = Some(hit.receipt_id.clone());
    } else if let Some(first) = check.lean_receipt_hashes.first() {
        check.status = VerifiedBuildStatus::Mismatch;
        check.source = Some(SOURCE_LEAN_RECEIPT.into());
        check.verified_hash = Some(first.build_hash.clone());
        check.receipt_id = Some(first.receipt_id.clone());
    } else if osec_failed {
        check.status = VerifiedBuildStatus::Unavailable;
    } else {
        check.status = VerifiedBuildStatus::Unverified;
    }
    check
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::dual_hash;

    const VERIFIED: &str = r#"{"is_verified":true,"message":"On chain program verified","on_chain_hash":"7d2fde77a15cfc4554f3f970219ff21413acfd99b2db462c54a6ac8abb7224c4","executable_hash":"7d2fde77a15cfc4554f3f970219ff21413acfd99b2db462c54a6ac8abb7224c4","repo_url":"https://github.com/Kamino-Finance/klend/tree/c3258aaab68c1820fb0e34cab33d0d5e09ebf118","commit":"c3258aaab68c1820fb0e34cab33d0d5e09ebf118","last_verified_at":"2026-12-07T13:10:24.029862","is_frozen":false,"is_closed":false}"#;
    const NOT_VERIFIED: &str = r#"{"is_verified":false,"message":"On chain program not verified","on_chain_hash":"d48660833989ecea3145ff726164fe640bd90696f03ce00dfd0cda258cbf2fac","executable_hash":"","repo_url":"https://github.com/Squads-Protocol/v4/tree/3742e5521a3e833f24a4c6bc024dd1aa5385d010","commit":"3742e5521a3e833f24a4c6bc024dd1aa5385d010","last_verified_at":null,"is_frozen":true,"is_closed":false}"#;
    const STALE: &str = r#"{"is_verified":false,"message":"On chain program not verified","on_chain_hash":"db89efca1670f85397f978e9a02f6c2806a9adaa17ebb5783e7e99eddcb26be3","executable_hash":"daeb88a604e11a83382fd2e318abb99e455fd02a2b612227e61e0bb7b5568ab7","repo_url":"https://github.com/marinade-finance/liquid-staking-program","commit":"","last_verified_at":"2024-01-26T07:53:47.286115","is_frozen":false,"is_closed":false}"#;
    const NONE_COMMIT: &str = r#"{"is_verified":true,"on_chain_hash":"6877a5b732b3494b828a324ec846d526d962223959534dbaf4209e0da3b2d6a9","executable_hash":"6877a5b732b3494b828a324ec846d526d962223959534dbaf4209e0da3b2d6a9","repo_url":"https://github.com/Ellipsis-Labs/phoenix-v1","commit":"None","last_verified_at":"2024-12-12T13:23:28.496764"}"#;

    fn live_with_stripped(stripped_source: &[u8], pad: usize) -> LiveDigests {
        let mut region = stripped_source.to_vec();
        region.extend(std::iter::repeat_n(0u8, pad));
        let h = dual_hash(&region);
        LiveDigests::new(&h, &region, Some(stripped_source.len()))
    }

    fn digests_for(stripped: &str, padded: &str) -> LiveDigests {
        LiveDigests {
            padded_sha256: padded.into(),
            stripped_sha256: stripped.into(),
            elf_extent_sha256: Some(stripped.into()),
        }
    }

    #[test]
    fn parses_verified_status() {
        let s: OsecStatus = serde_json::from_str(VERIFIED).unwrap();
        assert!(s.is_verified);
        assert_eq!(
            s.verified_hash().as_deref(),
            Some("7d2fde77a15cfc4554f3f970219ff21413acfd99b2db462c54a6ac8abb7224c4")
        );
        assert_eq!(
            s.repository().as_deref(),
            Some("https://github.com/Kamino-Finance/klend/tree/c3258aaab68c1820fb0e34cab33d0d5e09ebf118")
        );
        assert_eq!(
            s.commit_hash().as_deref(),
            Some("c3258aaab68c1820fb0e34cab33d0d5e09ebf118")
        );
        assert!(s.has_verified_build());
    }

    #[test]
    fn parses_unverified_status_and_placeholders() {
        let s: OsecStatus = serde_json::from_str(NOT_VERIFIED).unwrap();
        assert!(!s.is_verified);
        assert!(s.verified_hash().is_none());
        assert!(!s.has_verified_build());
        assert!(s.chain_hash().is_some());
        let p: OsecStatus = serde_json::from_str(NONE_COMMIT).unwrap();
        assert!(p.commit_hash().is_none());
        assert!(p.repository().is_some());
    }

    #[test]
    fn verified_build_matching_stripped_digest_is_match() {
        let s: OsecStatus = serde_json::from_str(VERIFIED).unwrap();
        let live = digests_for(
            "7d2fde77a15cfc4554f3f970219ff21413acfd99b2db462c54a6ac8abb7224c4",
            "c235324633af2f4ec235324633af2f4ec235324633af2f4ec235324633af2f4e",
        );
        let c = evaluate(DEFAULT_OSEC_API_URL, Ok(s), None, &live);
        assert_eq!(c.status, VerifiedBuildStatus::Match);
        assert_eq!(c.source.as_deref(), Some(SOURCE_SOLANA_VERIFY));
        assert_eq!(c.matched_digest, Some(DigestKind::Stripped));
        assert!(c.commit.is_some());
    }

    #[test]
    fn verified_build_differing_from_live_bytes_is_mismatch() {
        let s: OsecStatus = serde_json::from_str(VERIFIED).unwrap();
        let live = live_with_stripped(b"\x7fELF-other-bytes", 8);
        let c = evaluate(DEFAULT_OSEC_API_URL, Ok(s), None, &live);
        assert_eq!(c.status, VerifiedBuildStatus::Mismatch);
        assert_eq!(c.matched_digest, None);
    }

    #[test]
    fn stale_executable_hash_is_mismatch() {
        let s: OsecStatus = serde_json::from_str(STALE).unwrap();
        let live = digests_for(
            "db89efca1670f85397f978e9a02f6c2806a9adaa17ebb5783e7e99eddcb26be3",
            "296fd550ce78a556296fd550ce78a556296fd550ce78a556296fd550ce78a556",
        );
        let c = evaluate(DEFAULT_OSEC_API_URL, Ok(s), None, &live);
        assert_eq!(c.status, VerifiedBuildStatus::Mismatch);
        assert_eq!(c.source.as_deref(), Some(SOURCE_SOLANA_VERIFY));
        assert_eq!(
            c.verified_hash.as_deref(),
            Some("daeb88a604e11a83382fd2e318abb99e455fd02a2b612227e61e0bb7b5568ab7")
        );
    }

    #[test]
    fn unverified_without_receipts_is_unverified() {
        let s: OsecStatus = serde_json::from_str(NOT_VERIFIED).unwrap();
        let live = digests_for(
            "d48660833989ecea3145ff726164fe640bd90696f03ce00dfd0cda258cbf2fac",
            "dec8d3e0fae58c7cdec8d3e0fae58c7cdec8d3e0fae58c7cdec8d3e0fae58c7c",
        );
        let c = evaluate(DEFAULT_OSEC_API_URL, Ok(s), None, &live);
        assert_eq!(c.status, VerifiedBuildStatus::Unverified);
        assert!(c.source.is_none());
        let osec = c.osec.unwrap();
        assert_eq!(osec.on_chain_hash_matches, Some(DigestKind::Stripped));
    }

    #[test]
    fn failed_lookup_without_receipts_is_unavailable() {
        let live = live_with_stripped(b"abc", 0);
        let c = evaluate(DEFAULT_OSEC_API_URL, Err("timeout".into()), None, &live);
        assert_eq!(c.status, VerifiedBuildStatus::Unavailable);
        assert_eq!(c.note.as_deref(), Some("timeout"));
    }

    fn lookup_with(receipts: Vec<Receipt>) -> LeanLookup {
        LeanLookup {
            api_url: "https://leanclient.app".into(),
            listed: true,
            facts: Default::default(),
            receipts,
            excluded_receipts: Vec::new(),
            notes: Vec::new(),
        }
    }

    fn receipt(id: &str, build_hash: Option<&str>, accepted: bool) -> Receipt {
        Receipt {
            id: id.into(),
            origin: crate::lean::ReceiptOrigin::Directory,
            program: "x".into(),
            title: None,
            state: None,
            statement_hash: None,
            subject: crate::lean::Subject::Model,
            build_hash: build_hash.map(str::to_string),
            build_binding: crate::lean::BuildBinding::NoBuildHash,
            flags: Vec::new(),
            decoded_flags: Vec::new(),
            unmodelled_syscall: false,
            bounty: None,
            standard: None,
            slot: None,
            prover: None,
            theorem: None,
            accepted,
        }
    }

    #[test]
    fn lean_receipt_hash_matching_padded_digest_is_match() {
        let region = b"\x7fELF-lean-program".to_vec();
        let h = dual_hash(&region);
        let live = LiveDigests::new(&h, &region, Some(region.len()));
        let lookup = lookup_with(vec![
            receipt("old", Some(&"11".repeat(32)), true),
            receipt("cur", Some(&h.padded_sha256), true),
        ]);
        let s: OsecStatus = serde_json::from_str(NOT_VERIFIED).unwrap();
        let c = evaluate(DEFAULT_OSEC_API_URL, Ok(s), Some(&lookup), &live);
        assert_eq!(c.status, VerifiedBuildStatus::Match);
        assert_eq!(c.source.as_deref(), Some(SOURCE_LEAN_RECEIPT));
        assert_eq!(c.receipt_id.as_deref(), Some("cur"));
        assert_eq!(c.matched_digest, Some(DigestKind::PaddedAndStripped));
    }

    #[test]
    fn lean_receipt_hashes_all_differing_is_mismatch() {
        let region = b"\x7fELF-lean-program".to_vec();
        let h = dual_hash(&region);
        let live = LiveDigests::new(&h, &region, Some(region.len()));
        let lookup = lookup_with(vec![receipt("old", Some(&"22".repeat(32)), true)]);
        let c = evaluate(
            DEFAULT_OSEC_API_URL,
            Err("offline".into()),
            Some(&lookup),
            &live,
        );
        assert_eq!(c.status, VerifiedBuildStatus::Mismatch);
        assert_eq!(c.source.as_deref(), Some(SOURCE_LEAN_RECEIPT));
    }

    #[test]
    fn unaccepted_or_hashless_receipts_do_not_count() {
        let region = b"\x7fELF-lean-program".to_vec();
        let h = dual_hash(&region);
        let live = LiveDigests::new(&h, &region, Some(region.len()));
        let lookup = lookup_with(vec![
            receipt("pending", Some(&h.padded_sha256), false),
            receipt("nohash", None, true),
        ]);
        let s: OsecStatus = serde_json::from_str(NOT_VERIFIED).unwrap();
        let c = evaluate(DEFAULT_OSEC_API_URL, Ok(s), Some(&lookup), &live);
        assert_eq!(c.status, VerifiedBuildStatus::Unverified);
        assert!(c.lean_receipt_hashes.is_empty());
    }

    #[test]
    fn elf_extent_digest_can_match() {
        let mut region = b"\x7fELF-body\x00\x00".to_vec();
        let extent = region.len();
        region.extend_from_slice(&[1, 2, 3]);
        let h = dual_hash(&region);
        let live = LiveDigests::new(&h, &region, Some(extent));
        let extent_hash = sha256_hex(&region[..extent]);
        assert_eq!(live.matching(&extent_hash), Some(DigestKind::ElfExtent));
    }
}
