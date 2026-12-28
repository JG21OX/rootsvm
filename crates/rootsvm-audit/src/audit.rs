//! Audit orchestration: combines on-chain reads, Lean Client receipts and gap classification.

use crate::elf::{analyze_elf, ElfAnalysis, ElfError, ElfSummary};
use crate::gap::{classify, GapAssessment};
use crate::hash::{compare_expected, HashMatch};
use crate::lean::{LeanClient, LeanError, LeanLookup};
use crate::loader::{
    decode_deployment, decode_program_account, LoaderError, ProgramDeployment,
    PROGRAMDATA_HEADER_LEN,
};
use crate::mint::{decode_metadata, decode_mint, MetadataInfo, MintError, MintInfo};
use crate::pubkey::{metadata_pda, Pubkey};
use crate::rpc::{RpcClient, RpcError};
use crate::verified_build::{LiveDigests, OsecClient, VerifiedBuildCheck};
use crate::verify::{compare_build_bytes, ReceiptBuildMatch, VerifyBuildReport};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuditError {
    #[error(transparent)]
    Rpc(#[from] RpcError),
    #[error(transparent)]
    Loader(#[from] LoaderError),
    #[error(transparent)]
    Mint(#[from] MintError),
    #[error(transparent)]
    Lean(#[from] LeanError),
    #[error(transparent)]
    Elf(#[from] ElfError),
    #[error("failed to read {path}: {reason}")]
    Io { path: String, reason: String },
    #[error("{0}")]
    Input(String),
}

/// A program to audit, with optional label, expected hash and mints.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProgramTarget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub address: String,
    #[serde(
        default,
        alias = "expected_sha256",
        alias = "certified_sha256",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mints: Vec<String>,
}

/// Options shared by every audit run.
#[derive(Debug, Clone)]
pub struct AuditOptions {
    pub rpc_url: String,
    pub lean_api_url: String,
    /// Skip Lean Client lookups.
    pub skip_lean: bool,
    /// Check published verified-build hashes (OtterSec solana-verify and Lean Client receipts).
    pub check_verified_build: bool,
    /// OtterSec verified programs API base URL.
    pub osec_api_url: String,
}

/// Expected hash comparison.
#[derive(Debug, Clone, Serialize)]
pub struct ExpectedHashCheck {
    pub expected_sha256: String,
    pub result: HashMatch,
    pub matched: bool,
}

/// Mint and metadata findings.
#[derive(Debug, Clone, Serialize)]
pub struct MintCheck {
    #[serde(flatten)]
    pub mint: MintInfo,
    pub metadata_address: Option<Pubkey>,
    /// `None` when the metadata account does not exist.
    pub metadata: Option<MetadataInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_note: Option<String>,
}

/// Severity of a warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Warning,
    Info,
}

/// A surfaced finding.
#[derive(Debug, Clone, Serialize)]
pub struct Warning {
    pub code: String,
    pub severity: Severity,
    pub message: String,
}

impl Warning {
    fn warn(code: &str, message: String) -> Self {
        Warning {
            code: code.into(),
            severity: Severity::Warning,
            message,
        }
    }
    fn info(code: &str, message: String) -> Self {
        Warning {
            code: code.into(),
            severity: Severity::Info,
            message,
        }
    }
}

/// Full audit of one program.
#[derive(Debug, Clone, Serialize)]
pub struct ProgramAudit {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(flatten)]
    pub deployment: ProgramDeployment,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elf: Option<ElfSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_hash: Option<ExpectedHashCheck>,
    /// Published verified-build hash check, present when `--check-verified-build` is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_build: Option<VerifiedBuildCheck>,
    pub mints: Vec<MintCheck>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lean_client: Option<LeanLookup>,
    pub receipt_count: usize,
    pub gap: GapAssessment,
    pub warnings: Vec<Warning>,
    /// Post-quantum readiness from the upgrade authority and imported sBPF syscalls.
    pub post_quantum: crate::post_quantum::PostQuantumReadiness,
}

/// Audit of a manifest or a set of programs.
#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub tool: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub round: Option<String>,
    pub rpc_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot: Option<u64>,
    pub programs: Vec<ProgramAudit>,
    pub summary: Summary,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Summary {
    pub programs: usize,
    pub immutable: usize,
    pub upgradeable: usize,
    pub expected_hash_mismatches: usize,
    pub receipts: usize,
    pub warnings: usize,
}

/// JSON manifest accepted by `rootsvm audit manifest` and `rootsvm audit round`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Manifest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Lean Client round id, for reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub round: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lean_api_url: Option<String>,
    #[serde(default)]
    pub programs: Vec<ProgramTarget>,
    /// Mints checked alongside every program in the manifest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mints: Vec<String>,
}

pub struct Auditor {
    rpc: RpcClient,
    lean: LeanClient,
    skip_lean: bool,
    osec: Option<OsecClient>,
}

impl Auditor {
    pub fn new(opts: &AuditOptions) -> Self {
        Auditor {
            rpc: RpcClient::new(opts.rpc_url.clone()),
            lean: LeanClient::new(opts.lean_api_url.clone()),
            skip_lean: opts.skip_lean,
            osec: opts
                .check_verified_build
                .then(|| OsecClient::new(opts.osec_api_url.clone())),
        }
    }

    pub fn rpc_url(&self) -> &str {
        self.rpc.url()
    }

    /// Reads the deployment of an upgradeable program along with the raw ELF region of ProgramData.
    pub fn deployment_with_elf(
        &self,
        program: &Pubkey,
    ) -> Result<(ProgramDeployment, Vec<u8>), AuditError> {
        let program_account = self
            .rpc
            .get_account(program)?
            .ok_or(LoaderError::NotFound(*program))?;
        let pd_address =
            decode_program_account(program, &program_account.owner, &program_account.data)?;
        let pd_account = self
            .rpc
            .get_account(&pd_address)?
            .ok_or(LoaderError::NotFound(pd_address))?;
        let (_, deployment) = decode_deployment(
            program,
            &program_account.owner,
            &program_account.data,
            &pd_account.owner,
            &pd_account.data,
        )?;
        let elf_bytes = pd_account.data[PROGRAMDATA_HEADER_LEN..].to_vec();
        Ok((deployment, elf_bytes))
    }

    /// Reads the deployment of an upgradeable program.
    pub fn deployment(&self, program: &Pubkey) -> Result<ProgramDeployment, AuditError> {
        let (deployment, _) = self.deployment_with_elf(program)?;
        Ok(deployment)
    }

    /// Fetches and analyzes the on-chain sBPF ELF for an upgradeable program.
    pub fn inspect_onchain_elf(&self, program: &Pubkey) -> Result<ElfAnalysis, AuditError> {
        let slot = self.rpc.get_slot().ok();
        let (deployment, elf_bytes) = self.deployment_with_elf(program)?;
        let mut analysis = analyze_elf(
            &elf_bytes,
            program.to_string(),
            Some(deployment.programdata),
            slot,
        )?;
        analysis.set_upgrade_authority(deployment.upgrade_authority.authority().as_ref());
        Ok(analysis)
    }

    /// Compares a local `.so` binary against an on-chain upgradeable program's `ProgramData`.
    pub fn verify_build(
        &self,
        program: &Pubkey,
        local_path: &std::path::Path,
    ) -> Result<VerifyBuildReport, AuditError> {
        let local_bytes = std::fs::read(local_path).map_err(|e| AuditError::Io {
            path: local_path.display().to_string(),
            reason: e.to_string(),
        })?;
        let slot = self.rpc.get_slot().ok();
        let (deployment, onchain_bytes) = self.deployment_with_elf(program)?;
        let local_hashes = crate::hash::dual_hash(&local_bytes);
        let local_elf = analyze_elf(&local_bytes, local_path.display().to_string(), None, None)
            .ok()
            .map(|a| a.summary());
        let onchain_analysis = analyze_elf(
            &onchain_bytes,
            program.to_string(),
            Some(deployment.programdata),
            slot,
        )
        .ok();
        let onchain_elf_bytes = onchain_analysis.as_ref().map(|a| a.elf_bytes);
        let onchain_elf = onchain_analysis.as_ref().map(|a| a.summary());

        let (status, first_diff_offset, local_byte, onchain_byte) = compare_build_bytes(
            &local_bytes,
            &onchain_bytes,
            onchain_elf_bytes,
            &local_hashes,
            &deployment.hashes,
        );

        let mut lean_receipts_checked = 0usize;
        let mut lean_receipts_matching_local = 0usize;
        let mut lean_receipt_matches = Vec::new();
        if !self.skip_lean {
            let lookup = self.lean.lookup(
                program,
                &deployment.hashes.padded_sha256,
                &deployment.hashes.stripped_sha256,
            )?;
            lean_receipts_checked = lookup.receipts.len();
            for r in &lookup.receipts {
                let matches_local = r.build_hash.as_deref().is_some_and(|bh| {
                    bh == local_hashes.padded_sha256 || bh == local_hashes.stripped_sha256
                });
                if matches_local {
                    lean_receipts_matching_local += 1;
                }
                lean_receipt_matches.push(ReceiptBuildMatch {
                    id: r.id.clone(),
                    build_hash: r.build_hash.clone(),
                    matches_local,
                });
            }
        }

        Ok(VerifyBuildReport {
            tool: "rootsvm verify-build".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            rpc_url: self.rpc.url().to_string(),
            slot,
            program: *program,
            programdata: deployment.programdata,
            local_path: local_path.display().to_string(),
            status,
            upgrade_authority: deployment.upgrade_authority,
            last_deploy_slot: deployment.last_deploy_slot,
            local_bytes: local_bytes.len(),
            onchain_bytes: onchain_bytes.len(),
            onchain_elf_bytes,
            local_hashes,
            onchain_hashes: deployment.hashes,
            first_diff_offset,
            local_byte,
            onchain_byte,
            local_elf,
            onchain_elf,
            lean_receipts_checked,
            lean_receipts_matching_local,
            lean_receipt_matches,
        })
    }

    /// Reads a mint and its Metaplex metadata, when present.
    pub fn mint(&self, mint: &Pubkey) -> Result<MintCheck, AuditError> {
        let account = self
            .rpc
            .get_account(mint)?
            .ok_or_else(|| AuditError::Input(format!("mint {mint} was not found")))?;
        let info = decode_mint(mint, &account.owner, &account.data)?;
        let (metadata_address, metadata, metadata_note) = match metadata_pda(mint) {
            Some((pda, _)) => match self.rpc.get_account(&pda)? {
                Some(meta_account) => {
                    match decode_metadata(&pda, &meta_account.owner, &meta_account.data) {
                        Ok(m) if m.mint == *mint => (Some(pda), Some(m), None),
                        Ok(m) => (
                            Some(pda),
                            None,
                            Some(format!("metadata account names mint {}", m.mint)),
                        ),
                        Err(e) => (Some(pda), None, Some(e.to_string())),
                    }
                }
                None => (Some(pda), None, Some("no Metaplex metadata account".into())),
            },
            None => (
                None,
                None,
                Some("metadata address could not be derived".into()),
            ),
        };
        Ok(MintCheck {
            mint: info,
            metadata_address,
            metadata,
            metadata_note,
        })
    }

    /// Audits one program target.
    pub fn audit_program(
        &self,
        target: &ProgramTarget,
        shared_mints: &[String],
    ) -> Result<ProgramAudit, AuditError> {
        let program = Pubkey::parse(&target.address).map_err(AuditError::Input)?;
        let (deployment, elf_bytes) = self.deployment_with_elf(&program)?;
        let analysis = analyze_elf(
            &elf_bytes,
            program.to_string(),
            Some(deployment.programdata),
            None,
        )
        .ok();
        let elf_extent = analysis.as_ref().map(|a| a.elf_bytes);
        let elf = analysis.map(|a| a.summary());
        let mut warnings = Vec::new();

        match deployment.upgrade_authority.authority() {
            Some(a) => {
                let kind = if a.is_on_curve() {
                    "on-curve Ed25519 key"
                } else {
                    "off-curve PDA / multisig"
                };
                warnings.push(Warning::warn(
                    "live_upgrade_authority",
                    format!("program is upgradeable by {a} ({kind})"),
                ));
            }
            None => {
                if let Some(l) = deployment.leftover_authority_bytes {
                    warnings.push(Warning::info(
                        "leftover_authority_bytes",
                        format!("immutable (option byte 0); bytes 13..45 still hold {l}, which grants no upgrade rights"),
                    ));
                }
            }
        }

        let expected_hash = match &target.expected_hash {
            Some(h) => {
                let expected = crate::hash::normalize_hex(h).map_err(AuditError::Input)?;
                let result =
                    compare_expected(&expected, &deployment.hashes).map_err(AuditError::Input)?;
                if !result.matched() {
                    warnings.push(Warning::warn(
                        "hash_mismatch",
                        format!("expected hash {expected} matches neither the padded nor the stripped SHA-256"),
                    ));
                }
                Some(ExpectedHashCheck {
                    expected_sha256: expected,
                    result,
                    matched: result.matched(),
                })
            }
            None => None,
        };

        let mut mints = Vec::new();
        let mut mint_list: Vec<String> = target.mints.clone();
        for m in shared_mints {
            if !mint_list.contains(m) {
                mint_list.push(m.clone());
            }
        }
        for m in &mint_list {
            let mint_key = Pubkey::parse(m).map_err(AuditError::Input)?;
            let check = self.mint(&mint_key)?;
            if let crate::mint::MintAuthority::Active { authority } = check.mint.mint_authority {
                warnings.push(Warning::warn(
                    "live_mint_authority",
                    format!("mint {mint_key} has an active mint authority {authority}"),
                ));
            }
            if let crate::mint::MintAuthority::Active { authority } = check.mint.freeze_authority {
                warnings.push(Warning::warn(
                    "live_freeze_authority",
                    format!("mint {mint_key} has an active freeze authority {authority}"),
                ));
            }
            if let Some(meta) = &check.metadata {
                if meta.is_mutable {
                    warnings.push(Warning::warn(
                        "mutable_metadata",
                        format!(
                            "mint {mint_key} metadata is mutable (update authority {})",
                            meta.update_authority
                        ),
                    ));
                }
            }
            mints.push(check);
        }

        let lean_client = if self.skip_lean {
            None
        } else {
            Some(self.lean.lookup(
                &program,
                &deployment.hashes.padded_sha256,
                &deployment.hashes.stripped_sha256,
            )?)
        };

        let receipts = lean_client
            .as_ref()
            .map(|l| l.receipts.as_slice())
            .unwrap_or(&[]);
        let gap = if self.skip_lean {
            GapAssessment {
                class: crate::gap::GapClass::None,
                reasons: vec!["Lean Client lookup skipped".into()],
            }
        } else {
            classify(receipts)
        };
        if let Some(l) = &lean_client {
            if l.receipts.is_empty() {
                warnings.push(Warning::warn(
                    "zero_receipts",
                    if l.listed {
                        "Lean Client lists this program but has no receipts for this exact program address".into()
                    } else {
                        "Lean Client has no listing or receipts for this exact program address".into()
                    },
                ));
            }
            let unmodelled = receipts.iter().filter(|r| r.unmodelled_syscall).count();
            if unmodelled > 0 {
                warnings.push(Warning::warn(
                    "unmodelled_syscalls",
                    format!("{unmodelled} receipt(s) carry UNMODELLED_SYSCALL"),
                ));
            }
            let unbound = receipts
                .iter()
                .filter(|r| r.build_binding == crate::lean::BuildBinding::Differs)
                .count();
            if unbound > 0 {
                warnings.push(Warning::warn(
                    "receipt_build_mismatch",
                    format!("{unbound} receipt(s) carry a build_hash that matches neither on-chain digest"),
                ));
            }
            if !l.excluded_receipts.is_empty() {
                warnings.push(Warning::info(
                    "excluded_receipts",
                    format!("{} listed receipt(s) were not attributed because they record a different program address", l.excluded_receipts.len()),
                ));
            }
            for n in &l.notes {
                warnings.push(Warning::info("lean_client_note", n.clone()));
            }
        }
        if !receipts.is_empty() && gap.class != crate::gap::GapClass::BytecodeEquivalent {
            warnings.push(Warning::info(
                "proof_gap",
                format!(
                    "gap classification {}: receipts do not establish bytecode equivalence",
                    gap.class.label()
                ),
            ));
        }

        let verified_build = self.osec.as_ref().map(|osec| {
            let live = LiveDigests::new(&deployment.hashes, &elf_bytes, elf_extent);
            let status = osec.status(&program);
            crate::verified_build::evaluate(osec.base(), status, lean_client.as_ref(), &live)
        });
        if let Some(v) = &verified_build {
            if v.status == crate::verified_build::VerifiedBuildStatus::Mismatch {
                warnings.push(Warning::warn(
                    "verified_build_mismatch",
                    format!(
                        "{} hash {} differs from the live ProgramData SHA-256 digests",
                        v.source.as_deref().unwrap_or("verified build"),
                        v.verified_hash.as_deref().unwrap_or("")
                    ),
                ));
            }
        }

        let receipt_count = receipts.len();
        let post_quantum = crate::post_quantum::classify_bytes_with_authority(
            elf.iter()
                .flat_map(|e| e.syscalls.iter())
                .filter_map(|s| s.name.as_deref()),
            deployment.upgrade_authority.authority().as_ref(),
            &elf_bytes,
        );

        Ok(ProgramAudit {
            name: target.name.clone(),
            deployment,
            elf,
            expected_hash,
            verified_build,
            mints,
            lean_client,
            receipt_count,
            gap,
            warnings,
            post_quantum,
        })
    }

    /// Audits a list of program targets.
    pub fn audit_all(
        &self,
        name: Option<String>,
        round: Option<String>,
        targets: &[ProgramTarget],
        shared_mints: &[String],
    ) -> Result<AuditReport, AuditError> {
        let slot = self.rpc.get_slot().ok();
        let mut programs = Vec::new();
        for t in targets {
            programs.push(self.audit_program(t, shared_mints)?);
        }
        let mut summary = Summary {
            programs: programs.len(),
            ..Default::default()
        };
        for p in &programs {
            if p.deployment.upgrade_authority.is_immutable() {
                summary.immutable += 1;
            } else {
                summary.upgradeable += 1;
            }
            if p.expected_hash
                .as_ref()
                .map(|e| !e.matched)
                .unwrap_or(false)
            {
                summary.expected_hash_mismatches += 1;
            }
            summary.receipts += p.receipt_count;
            summary.warnings += p
                .warnings
                .iter()
                .filter(|w| w.severity == Severity::Warning)
                .count();
        }
        Ok(AuditReport {
            tool: "rootsvm audit".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            name,
            round,
            rpc_url: self.rpc.url().to_string(),
            slot,
            programs,
            summary,
        })
    }

    /// Builds program targets from a public Lean Client round listing.
    pub fn round_targets(&self, id: &str) -> Result<(String, Vec<ProgramTarget>), AuditError> {
        let body = self
            .lean
            .round(id)?
            .ok_or_else(|| AuditError::Input(format!("Lean Client round '{id}' was not found")))?;
        let name = body
            .pointer("/round/name")
            .and_then(|v| v.as_str())
            .unwrap_or(id)
            .to_string();
        let programs = body
            .pointer("/round/programs")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                AuditError::Input(format!("Lean Client round '{id}' lists no programs"))
            })?;
        let mut targets = Vec::new();
        for p in programs {
            let address = p.get("address").and_then(|v| v.as_str()).ok_or_else(|| {
                AuditError::Input(format!("round '{id}' program without an address"))
            })?;
            targets.push(ProgramTarget {
                name: p.get("name").and_then(|v| v.as_str()).map(str::to_string),
                address: address.to_string(),
                expected_hash: p
                    .get("certified_sha256")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                mints: Vec::new(),
            });
        }
        Ok((name, targets))
    }
}
