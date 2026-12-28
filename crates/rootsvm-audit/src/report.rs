//! JSON and Markdown report rendering.

use crate::audit::{AuditReport, MintCheck, ProgramAudit, Severity};
use crate::elf::{ElfAnalysis, ElfSummary};
use crate::lean::Receipt;
use crate::loader::UpgradeAuthority;
use crate::mint::MintAuthority;
use crate::verify::VerifyBuildReport;
use std::fmt::Write;

/// Output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Markdown,
    Json,
}

impl Format {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "markdown" | "md" => Ok(Format::Markdown),
            "json" => Ok(Format::Json),
            other => Err(format!(
                "unknown format '{other}', expected markdown or json"
            )),
        }
    }
}

pub fn render(report: &AuditReport, format: Format) -> String {
    match format {
        Format::Json => serde_json::to_string_pretty(report)
            .unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")),
        Format::Markdown => markdown(report),
    }
}

fn authority(a: &UpgradeAuthority) -> String {
    match a {
        UpgradeAuthority::Immutable => "immutable".into(),
        UpgradeAuthority::Upgradeable { authority } => format!("upgradeable by `{authority}`"),
    }
}

fn mint_authority(a: &MintAuthority) -> String {
    match a {
        MintAuthority::Active { authority } => format!(
            "active `{authority}` ({})",
            crate::mint::AuthorityKeyKind::classify(authority).label()
        ),
        MintAuthority::Revoked => "revoked".into(),
    }
}

fn syscall_list(names: &[String]) -> String {
    if names.is_empty() {
        "none".to_string()
    } else {
        names
            .iter()
            .map(|n| format!("`{n}`"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

fn mint_section(out: &mut String, mints: &[MintCheck]) {
    for m in mints {
        let _ = writeln!(out, "#### Mint `{}`\n", m.mint.mint);
        let _ = writeln!(out, "| Field | Value |");
        let _ = writeln!(out, "| --- | --- |");
        let program = match m.mint.token_program {
            crate::mint::TokenProgram::SplToken => "SPL Token",
            crate::mint::TokenProgram::Token2022 => "Token-2022",
        };
        let _ = writeln!(out, "| Token program | {program} |");
        let _ = writeln!(
            out,
            "| Mint authority | {} |",
            mint_authority(&m.mint.mint_authority)
        );
        let _ = writeln!(
            out,
            "| Freeze authority | {} |",
            mint_authority(&m.mint.freeze_authority)
        );
        let _ = writeln!(out, "| Supply (base units) | {} |", m.mint.supply);
        let _ = writeln!(out, "| Decimals | {} |", m.mint.decimals);
        let _ = writeln!(out, "| Initialized | {} |", m.mint.is_initialized);
        if let Some(addr) = m.metadata_address {
            let _ = writeln!(out, "| Metadata address | `{addr}` |");
        }
        match &m.metadata {
            Some(md) => {
                let _ = writeln!(out, "| Metadata name | {} |", cell(&md.name));
                let _ = writeln!(out, "| Metadata symbol | {} |", cell(&md.symbol));
                let _ = writeln!(out, "| Update authority | `{}` |", md.update_authority);
                let _ = writeln!(out, "| Metadata mutable | {} |", md.is_mutable);
            }
            None => {
                let _ = writeln!(
                    out,
                    "| Metaplex metadata | {} |",
                    cell(m.metadata_note.as_deref().unwrap_or("not found"))
                );
            }
        }
        let _ = writeln!(out);
        if !m.mint.extensions.is_empty() {
            let _ = writeln!(out, "##### Token-2022 Extensions
");
            let _ = writeln!(out, "| Type | Extension | Bytes | Details |");
            let _ = writeln!(out, "| ---: | --- | ---: | --- |");
            for ext in &m.mint.extensions {
                let mut detail = ext.detail.clone().unwrap_or_default();
                if ext.truncated {
                    detail = if detail.is_empty() {
                        "truncated".into()
                    } else {
                        format!("{detail} (truncated)")
                    };
                }
                let _ = writeln!(
                    out,
                    "| {} | {} | {} | {} |",
                    ext.type_id,
                    cell(&ext.name),
                    ext.length,
                    if detail.is_empty() { "—" } else { &detail }
                );
            }
            let _ = writeln!(out);
        }
        let ext_auths: Vec<_> = m
            .mint
            .active_authorities
            .iter()
            .filter(|a| a.source != "mint")
            .collect();
        if !ext_auths.is_empty() {
            let _ = writeln!(out, "##### Token-2022 Extension Authorities
");
            let _ = writeln!(out, "| Role | Extension | Authority | Key type |");
            let _ = writeln!(out, "| --- | --- | --- | --- |");
            for auth in ext_auths {
                let _ = writeln!(
                    out,
                    "| {} | {} | `{}` | {} |",
                    cell(&auth.role),
                    cell(&auth.source),
                    auth.authority,
                    auth.key_kind.label()
                );
            }
            let _ = writeln!(out);
        }
    }
}

fn program_section(out: &mut String, p: &ProgramAudit) {
    let d = &p.deployment;
    let title = match &p.name {
        Some(n) => format!("{} (`{}`)", cell(n), d.program),
        None => format!("`{}`", d.program),
    };
    let _ = writeln!(out, "### {title}\n");
    let _ = writeln!(out, "| Field | Value |");
    let _ = writeln!(out, "| --- | --- |");
    let _ = writeln!(out, "| ProgramData | `{}` |", d.programdata);
    let _ = writeln!(out, "| Last deployed slot | {} |", d.last_deploy_slot);
    let _ = writeln!(
        out,
        "| Upgrade authority | {} |",
        authority(&d.upgrade_authority)
    );
    let _ = writeln!(
        out,
        "| Authority option byte | {} |",
        d.authority_option_byte
    );
    if let Some(l) = d.leftover_authority_bytes {
        let _ = writeln!(
            out,
            "| Leftover bytes 13..45 | `{l}` (ignored: option byte is 0) |"
        );
    }
    let _ = writeln!(
        out,
        "| Padded SHA-256 | `{}` ({} bytes) |",
        d.hashes.padded_sha256, d.hashes.padded_len
    );
    let _ = writeln!(
        out,
        "| Stripped SHA-256 | `{}` ({} bytes) |",
        d.hashes.stripped_sha256, d.hashes.stripped_len
    );
    if let Some(e) = &p.expected_hash {
        let _ = writeln!(
            out,
            "| Expected hash | `{}`: {} |",
            e.expected_sha256,
            e.result.label()
        );
    }
    if let Some(v) = &p.verified_build {
        let status = match v.status {
            crate::verified_build::VerifiedBuildStatus::Match => "match",
            crate::verified_build::VerifiedBuildStatus::Mismatch => "mismatch",
            crate::verified_build::VerifiedBuildStatus::Unverified => "no verified build",
            crate::verified_build::VerifiedBuildStatus::Unavailable => "lookup unavailable",
        };
        let mut detail = status.to_string();
        if let Some(src) = &v.source {
            detail.push_str(&format!(" ({})", cell(src)));
        }
        if let Some(h) = &v.verified_hash {
            detail.push_str(&format!(": `{h}`"));
        }
        if let Some(d) = v.matched_digest {
            detail.push_str(&format!(", equals the {}", d.label()));
        }
        let _ = writeln!(out, "| Verified build | {detail} |");
        if let Some(repo) = &v.repo_url {
            let commit = v
                .commit
                .as_deref()
                .map(|c| format!(" at `{c}`"))
                .unwrap_or_default();
            let _ = writeln!(out, "| Verified build source | {}{commit} |", cell(repo));
        }
    }
    let _ = writeln!(out, "| Lean Client receipts | {} |", p.receipt_count);
    if let Some(elf) = &p.elf {
        let _ = writeln!(
            out,
            "| sBPF ELF | {} · {} bytes ELF ({} bytes `.text`) · CPI: {} · {} syscall(s) |",
            elf.sbpf_version.label(),
            elf.elf_bytes,
            elf.text_bytes,
            if elf.cpi_capable { "yes" } else { "no" },
            elf.syscall_count
        );
    }
    let _ = writeln!(out, "| Gap classification | **{}** |", p.gap.class.label());
    let pq = &p.post_quantum;
    let _ = writeln!(
        out,
        "| Post-quantum readiness | `{}` ({}) |",
        pq.status.label(),
        pq.upgrade_authority_posture.label()
    );
    let _ = writeln!(out, "| ECC syscalls | {} |", syscall_list(&pq.ecc_syscalls));
    let _ = writeln!(
        out,
        "| ECC precompiles | {} |",
        syscall_list(&pq.ecc_precompiles)
    );
    let _ = writeln!(
        out,
        "| ZK ElGamal Proof (`ZkE1Gama1Proof...`) | {} |",
        if pq.uses_zk_elgamal_proof {
            "embedded"
        } else {
            "not detected"
        }
    );
    let _ = writeln!(
        out,
        "| Instructions sysvar (informational) | {} |",
        if pq.uses_instructions_sysvar {
            "referenced"
        } else {
            "not detected"
        }
    );
    let _ = writeln!(
        out,
        "| BN254 (`alt_bn128`) | {} |",
        if pq.bn254_exposed {
            "exposed"
        } else {
            "not exposed"
        }
    );
    let _ = writeln!(
        out,
        "| Immutable ECC (cannot migrate) | {} |",
        if pq.immutable_ecc_locked { "yes" } else { "no" }
    );
    let _ = writeln!(
        out,
        "| Hash / PQ syscalls | {} |",
        syscall_list(&pq.hash_syscalls)
    );
    let _ = writeln!(
        out,
        "| SIMD-0579 (Idea, proposed) `sol_keccak_p1600` | {} |",
        if pq.uses_keccak_p1600 {
            "imported"
        } else {
            "not imported"
        }
    );
    let _ = writeln!(
        out,
        "| `sol_sha512` | {} |",
        if pq.uses_sha512 {
            "imported"
        } else {
            "not imported"
        }
    );
    let _ = writeln!(out, "| Assessment | {} |", cell(&pq.summary));
    let _ = writeln!(out);

    if let Some(elf) = &p.elf {
        elf_summary_section(out, elf);
    }

    if !p.gap.reasons.is_empty() {
        for r in &p.gap.reasons {
            let _ = writeln!(out, "- {}", cell(r));
        }
        let _ = writeln!(out);
    }

    if let Some(l) = &p.lean_client {
        if !l.receipts.is_empty() {
            let _ = writeln!(
                out,
                "| Receipt | Subject | State | Build binding | Flags | Title |"
            );
            let _ = writeln!(out, "| --- | --- | --- | --- | --- | --- |");
            for r in &l.receipts {
                let id: String = r.id.chars().take(12).collect();
                let _ = writeln!(
                    out,
                    "| `{id}` | {} | {} | {} | {} | {} |",
                    r.subject.label(),
                    r.state.as_deref().unwrap_or("recorded"),
                    r.build_binding.label(),
                    format_receipt_flags(r),
                    cell(r.title.as_deref().unwrap_or(""))
                );
            }
            let _ = writeln!(out);
        }
        if !l.excluded_receipts.is_empty() {
            let _ = writeln!(out, "Receipts listed but not attributed to this program:\n");
            for x in &l.excluded_receipts {
                let _ = writeln!(
                    out,
                    "- `{}`: {} (recorded program: {})",
                    x.id,
                    x.reason,
                    x.recorded_program.as_deref().unwrap_or("none")
                );
            }
            let _ = writeln!(out);
        }
    }

    mint_section(out, &p.mints);

    if p.warnings.is_empty() {
        let _ = writeln!(out, "No warnings.\n");
    } else {
        let _ = writeln!(out, "Findings:\n");
        for w in &p.warnings {
            let level = match w.severity {
                Severity::Warning => "warning",
                Severity::Info => "info",
            };
            let _ = writeln!(out, "- **{level}** `{}`: {}", w.code, cell(&w.message));
        }
        let _ = writeln!(out);
    }
}

/// Renders a report as Markdown.
pub fn markdown(report: &AuditReport) -> String {
    let mut out = String::new();
    let title = match (&report.name, &report.round) {
        (Some(n), _) => format!("RootSVM audit: {}", cell(n)),
        (None, Some(r)) => format!("RootSVM audit: round {}", cell(r)),
        (None, None) if report.programs.len() == 1 => "RootSVM audit".to_string(),
        (None, None) => "RootSVM audit: comparison".to_string(),
    };
    let _ = writeln!(out, "# {title}\n");
    let _ = writeln!(out, "- RPC: `{}`", report.rpc_url);
    if let Some(s) = report.slot {
        let _ = writeln!(out, "- Slot (finalized): {s}");
    }
    if let Some(r) = &report.round {
        let _ = writeln!(out, "- Round: `{}`", cell(r));
    }
    let _ = writeln!(out, "- Tool: {} {}\n", report.tool, report.version);

    if report.programs.len() > 1 {
        let _ = writeln!(
            out,
            "| Program | Upgrade authority | Expected hash | Receipts | Gap | Warnings |"
        );
        let _ = writeln!(out, "| --- | --- | --- | --- | --- | --- |");
        for p in &report.programs {
            let label = match &p.name {
                Some(n) => format!("{} `{}`", cell(n), p.deployment.program),
                None => format!("`{}`", p.deployment.program),
            };
            let expected = match &p.expected_hash {
                Some(e) => e.result.label(),
                None => "-",
            };
            let warns = p
                .warnings
                .iter()
                .filter(|w| w.severity == Severity::Warning)
                .count();
            let _ = writeln!(
                out,
                "| {label} | {} | {expected} | {} | {} | {warns} |",
                authority(&p.deployment.upgrade_authority),
                p.receipt_count,
                p.gap.class.label()
            );
        }
        let _ = writeln!(out);
    }

    for p in &report.programs {
        program_section(&mut out, p);
    }

    let s = &report.summary;
    let _ = writeln!(out, "## Summary\n");
    let _ = writeln!(
        out,
        "{} program(s): {} immutable, {} upgradeable; {} expected-hash mismatch(es); {} attributed receipt(s); {} warning(s).\n",
        s.programs, s.immutable, s.upgradeable, s.expected_hash_mismatches, s.receipts, s.warnings
    );
    let _ = writeln!(out, "Gap classes: `None` means no receipts for the exact program address; `ModelOnly` means receipts prove a model or carry an unmodelled gap to the ELF; `SourceLevel` means source is bound without bytecode equivalence; `BytecodeEquivalent` means the on-chain ELF hash is bound to an accepted bytecode proof with no unmodelled gaps.");
    out
}

fn format_receipt_flags(r: &Receipt) -> String {
    if r.flags.is_empty() {
        return "-".to_string();
    }
    let parts: Vec<String> = r
        .flags
        .iter()
        .map(|f| {
            if let Some(d) = r.decoded_flags.iter().find(|d| d.raw == *f) {
                if d.syscalls.is_empty() {
                    cell(f)
                } else {
                    let decoded: Vec<String> = d
                        .syscalls
                        .iter()
                        .map(|s| match &s.syscall {
                            Some(name) => format!("{} ({})", s.hash, name),
                            None => s.hash.clone(),
                        })
                        .collect();
                    format!("UNMODELLED_SYSCALL: {}", decoded.join(", "))
                }
            } else {
                cell(f)
            }
        })
        .collect();
    parts.join(", ")
}

fn elf_summary_section(out: &mut String, elf: &ElfSummary) {
    if elf.syscalls.is_empty() {
        return;
    }
    let names: Vec<String> = elf
        .syscalls
        .iter()
        .map(|s| match &s.name {
            Some(n) => format!("`{n}` ({})", s.hash),
            None => format!("`{}`", s.hash),
        })
        .collect();
    let _ = writeln!(
        out,
        "Syscalls ({}): {}
",
        elf.syscall_count,
        names.join(", ")
    );
}

/// Renders an `ElfAnalysis` as Markdown or JSON.
pub fn render_elf(analysis: &ElfAnalysis, format: Format) -> String {
    match format {
        Format::Json => serde_json::to_string_pretty(analysis)
            .unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")),
        Format::Markdown => markdown_elf(analysis),
    }
}

fn markdown_elf(a: &ElfAnalysis) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# RootSVM sBPF ELF analysis: `{}`
",
        cell(&a.source)
    );
    let _ = writeln!(out, "| Field | Value |");
    let _ = writeln!(out, "| --- | --- |");
    if let Some(pd) = a.programdata {
        let _ = writeln!(out, "| ProgramData | `{pd}` |");
    }
    if let Some(slot) = a.slot {
        let _ = writeln!(out, "| Slot (finalized) | {slot} |");
    }
    let _ = writeln!(out, "| Machine | {} |", cell(&a.machine_name));
    let _ = writeln!(
        out,
        "| sBPF version | {} (e_flags=0x{:x}) |",
        a.sbpf_version.label(),
        a.e_flags
    );
    let _ = writeln!(out, "| Entry point | `0x{:x}` |", a.entry_point);
    if a.sbpf_version == crate::elf::SbpfVersion::V3 {
        if a.strict_v3_issues.is_empty() {
            let _ = writeln!(out, "| Strict v3 header | pass (SIMD-0189) |");
        } else {
            let _ = writeln!(out, "| Strict v3 header | NON-STRICT ({}) |", cell(&a.strict_v3_issues.join("; ")));
        }
    }
    let _ = writeln!(out, "| Total bytes | {} |", a.total_bytes);
    let _ = writeln!(out, "| ELF extent | {} bytes |", a.elf_bytes);
    let _ = writeln!(
        out,
        "| Trailing bytes | {} (all zero: {}) |",
        a.trailing_bytes, a.trailing_all_zero
    );
    let _ = writeln!(out, "| `.text` size | {} bytes |", a.text_bytes);
    let _ = writeln!(out, "| ELF extent SHA-256 | `{}` |", a.elf_sha256);
    let _ = writeln!(
        out,
        "| Padded SHA-256 | `{}` ({} bytes) |",
        a.hashes.padded_sha256, a.hashes.padded_len
    );
    let _ = writeln!(
        out,
        "| Stripped SHA-256 | `{}` ({} bytes) |",
        a.hashes.stripped_sha256, a.hashes.stripped_len
    );
    let _ = writeln!(
        out,
        "| Capabilities | CPI: {}, panic: {}, crypto: {}, unknown syscalls: {} |",
        a.capabilities.cpi_capable,
        a.capabilities.uses_panic,
        a.capabilities.uses_crypto_syscalls,
        a.capabilities.unknown_syscalls.len()
    );
    let _ = writeln!(out);

    let pq = &a.post_quantum;
    let _ = writeln!(
        out,
        "## Post-Quantum Readiness
"
    );
    let _ = writeln!(out, "| Field | Value |");
    let _ = writeln!(out, "| --- | --- |");
    let _ = writeln!(out, "| Status | `{}` |", pq.status.label());
    let _ = writeln!(
        out,
        "| Upgrade authority posture | `{}` |",
        pq.upgrade_authority_posture.label()
    );
    let _ = writeln!(out, "| ECC syscalls | {} |", syscall_list(&pq.ecc_syscalls));
    let _ = writeln!(
        out,
        "| ECC precompiles | {} |",
        syscall_list(&pq.ecc_precompiles)
    );
    let _ = writeln!(
        out,
        "| ZK ElGamal Proof (`ZkE1Gama1Proof...`) | {} |",
        if pq.uses_zk_elgamal_proof {
            "embedded"
        } else {
            "not detected"
        }
    );
    let _ = writeln!(
        out,
        "| Instructions sysvar (informational) | {} |",
        if pq.uses_instructions_sysvar {
            "referenced"
        } else {
            "not detected"
        }
    );
    let _ = writeln!(
        out,
        "| BN254 (`alt_bn128`) | {} |",
        if pq.bn254_exposed {
            "exposed"
        } else {
            "not exposed"
        }
    );
    let _ = writeln!(
        out,
        "| Immutable ECC (cannot migrate) | {} |",
        if pq.immutable_ecc_locked { "yes" } else { "no" }
    );
    let _ = writeln!(
        out,
        "| Hash / PQ syscalls | {} |",
        syscall_list(&pq.hash_syscalls)
    );
    let _ = writeln!(
        out,
        "| SIMD-0579 (Idea, proposed) `sol_keccak_p1600` | {} |",
        if pq.uses_keccak_p1600 {
            "imported"
        } else {
            "not imported"
        }
    );
    let _ = writeln!(
        out,
        "| `sol_sha512` | {} |",
        if pq.uses_sha512 {
            "imported"
        } else {
            "not imported"
        }
    );
    let _ = writeln!(out, "| Assessment | {} |", cell(&pq.summary));
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "## Syscalls ({})
",
        a.syscalls.len()
    );
    if a.syscalls.is_empty() {
        let _ = writeln!(
            out,
            "No syscalls detected.
"
        );
    } else {
        let _ = writeln!(
            out,
            "| Hash | Symbol | Category | Call sites | In .dynsym |"
        );
        let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
        for s in &a.syscalls {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} | {} |",
                s.hash,
                s.name
                    .as_deref()
                    .map(|n| format!("`{n}`"))
                    .unwrap_or_else(|| "unknown".into()),
                s.category.label(),
                s.call_sites,
                if s.in_dynsym { "yes" } else { "no" }
            );
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(
        out,
        "## Sections ({})
",
        a.sections.len()
    );
    let _ = writeln!(out, "| Name | Type | Addr | Offset | Size |");
    let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
    for s in &a.sections {
        let _ = writeln!(
            out,
            "| `{}` | {} | `0x{:x}` | {} | {} |",
            cell(&s.name),
            cell(&s.sh_type_name),
            s.addr,
            s.offset,
            s.size
        );
    }
    let _ = writeln!(out);
    out
}

/// Renders a `VerifyBuildReport` as Markdown or JSON.
pub fn render_verify_build(report: &VerifyBuildReport, format: Format) -> String {
    match format {
        Format::Json => serde_json::to_string_pretty(report)
            .unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")),
        Format::Markdown => markdown_verify_build(report),
    }
}

fn markdown_verify_build(r: &VerifyBuildReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# RootSVM build verification: `{}`
",
        r.program
    );
    let _ = writeln!(out, "| Field | Value |");
    let _ = writeln!(out, "| --- | --- |");
    let _ = writeln!(out, "| Match status | **{}** |", r.status.label());
    let _ = writeln!(out, "| Program | `{}` |", r.program);
    let _ = writeln!(out, "| ProgramData | `{}` |", r.programdata);
    let _ = writeln!(out, "| Local artifact | `{}` |", cell(&r.local_path));
    let _ = writeln!(
        out,
        "| Upgrade authority | {} |",
        authority(&r.upgrade_authority)
    );
    let _ = writeln!(out, "| Last deployed slot | {} |", r.last_deploy_slot);
    if let Some(slot) = r.slot {
        let _ = writeln!(out, "| Checked slot (finalized) | {slot} |");
    }
    let _ = writeln!(out, "| Local bytes | {} |", r.local_bytes);
    let _ = writeln!(
        out,
        "| On-chain ProgramData ELF bytes | {} |",
        r.onchain_bytes
    );
    if let Some(eb) = r.onchain_elf_bytes {
        let _ = writeln!(out, "| On-chain ELF extent | {eb} bytes |");
    }
    let _ = writeln!(
        out,
        "| Local padded SHA-256 | `{}` |",
        r.local_hashes.padded_sha256
    );
    let _ = writeln!(
        out,
        "| Local stripped SHA-256 | `{}` |",
        r.local_hashes.stripped_sha256
    );
    let _ = writeln!(
        out,
        "| On-chain padded SHA-256 | `{}` |",
        r.onchain_hashes.padded_sha256
    );
    let _ = writeln!(
        out,
        "| On-chain stripped SHA-256 | `{}` |",
        r.onchain_hashes.stripped_sha256
    );
    if let Some(off) = r.first_diff_offset {
        let lb = r
            .local_byte
            .map(|b| format!("0x{b:02x}"))
            .unwrap_or_else(|| "EOF".into());
        let ob = r
            .onchain_byte
            .map(|b| format!("0x{b:02x}"))
            .unwrap_or_else(|| "EOF".into());
        let _ = writeln!(
            out,
            "| First differing byte | offset `{off}` (0x{off:x}): local={lb}, on-chain={ob} |"
        );
    }
    let _ = writeln!(
        out,
        "| Lean Client receipts matching local build | {} / {} |",
        r.lean_receipts_matching_local, r.lean_receipts_checked
    );
    let _ = writeln!(out);
    out
}
