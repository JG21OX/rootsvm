//! Post-quantum readiness classification from sBPF syscall imports, embedded
//! native elliptic-curve signature-verification precompile and ZK ElGamal Proof
//! program IDs, Instructions sysvar references, and upgrade authority posture.
//!
//! Classifies the cryptographic syscalls imported by an sBPF ELF into
//! quantum-vulnerable elliptic-curve primitives and hash / post-quantum primitives,
//! detects the Ed25519, secp256k1, and secp256r1 signature-verification precompiles
//! and the ZK ElGamal Proof program when their 32-byte program IDs are embedded in
//! the ELF, flags embedded Instructions sysvar references as an informational signal,
//! and combines that classification with the program's upgrade authority posture
//! (immutable, on-curve Ed25519 key, or off-curve PDA / multisig / governance account).

use serde::Serialize;

use crate::pubkey::Pubkey;

/// Proposed SIMD-0579 (status: Idea, not yet active on mainnet) Keccak-p[1600]
/// permutation syscall.
pub const KECCAK_P1600_SYSCALL: &str = "sol_keccak_p1600";

/// SHA-512 syscall. Anza's Ed25519-PoKoS construction relies on SHA-512.
pub const SHA512_SYSCALL: &str = "sol_sha512";

/// Hash and post-quantum-friendly syscalls tracked by the readiness audit.
pub const HASH_SYSCALLS: &[&str] = &[
    KECCAK_P1600_SYSCALL,
    "sol_sha256",
    SHA512_SYSCALL,
    "sol_keccak256",
    "sol_blake3",
    "sol_poseidon",
];

/// Native signature-verification precompiles whose embedded program IDs indicate
/// elliptic-curve verification performed through the Instructions sysvar.
pub const ECC_PRECOMPILES: &[(&str, &str)] = &[
    (
        "Ed25519SigVerify",
        "Ed25519SigVerify111111111111111111111111111",
    ),
    (
        "KeccakSecp256k1",
        "KeccakSecp256k11111111111111111111111111111",
    ),
    (
        "Secp256r1SigVerify",
        "Secp256r1SigVerify1111111111111111111111111",
    ),
];

/// Native ZK ElGamal Proof program ID (twisted ElGamal & Sigma proofs over
/// Curve25519 / Ristretto255, quantum-vulnerable elliptic-curve exposure).
pub const ZK_ELGAMAL_PROOF_PROGRAM: &str = "ZkE1Gama1Proof11111111111111111111111111111";

/// Solana Instructions sysvar ID. An embedded reference is an informational signal
/// that the program may inspect precompile instructions without embedding a
/// precompile program ID directly.
pub const INSTRUCTIONS_SYSVAR: &str = "Sysvar1nstructions1111111111111111111111111";

/// Returns `true` for quantum-vulnerable elliptic-curve syscalls:
/// `sol_secp256*`, `sol_alt_bn128_*`, and `sol_curve_*`.
pub fn is_ecc_syscall(name: &str) -> bool {
    name.starts_with("sol_secp256")
        || name.starts_with("sol_alt_bn128_")
        || name.starts_with("sol_curve_")
}

/// Returns `true` for BN254 (`alt_bn128`) syscalls.
pub fn is_bn254_syscall(name: &str) -> bool {
    name.starts_with("sol_alt_bn128_")
}

/// Returns `true` for hash / post-quantum-friendly syscalls.
pub fn is_hash_syscall(name: &str) -> bool {
    HASH_SYSCALLS.contains(&name)
}

/// Decodes a base58 program ID and returns its 32-byte public key.
pub fn decode_program_id(address: &str) -> Option<[u8; 32]> {
    Pubkey::parse(address).ok().map(|key| *key.as_bytes())
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Returns the native ECC signature-verification precompiles whose 32-byte
/// program IDs are embedded in `elf_bytes` (including `.rodata`).
pub fn detect_ecc_precompiles(elf_bytes: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    for (name, address) in ECC_PRECOMPILES {
        let Some(id) = decode_program_id(address) else {
            continue;
        };
        if contains_bytes(elf_bytes, &id) {
            found.push((*name).to_string());
        }
    }
    found
}

/// Returns `true` when the 32-byte ZK ElGamal Proof program ID
/// (`ZkE1Gama1Proof11111111111111111111111111111`) is embedded in `elf_bytes`.
pub fn detect_zk_elgamal_proof(elf_bytes: &[u8]) -> bool {
    decode_program_id(ZK_ELGAMAL_PROOF_PROGRAM).is_some_and(|id| contains_bytes(elf_bytes, &id))
}

/// Returns `true` when the 32-byte Instructions sysvar ID
/// (`Sysvar1nstructions1111111111111111111111111`) is embedded in `elf_bytes`.
pub fn detect_instructions_sysvar(elf_bytes: &[u8]) -> bool {
    decode_program_id(INSTRUCTIONS_SYSVAR).is_some_and(|id| contains_bytes(elf_bytes, &id))
}

/// Post-quantum readiness tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PostQuantumStatus {
    /// Immutable bytecode with no elliptic-curve syscall imports and no embedded
    /// ECC precompile or ZK ElGamal Proof program IDs. Does not cover caller
    /// Ed25519 signers, fee payers, or uninspected CPI targets.
    PqReady,
    /// Upgradeable (by an on-curve Ed25519 key or an off-curve PDA / multisig /
    /// governance account), with no elliptic-curve syscall imports and no embedded
    /// ECC precompile or ZK ElGamal Proof program IDs.
    UpgradeAuthorityExposed,
    /// The ELF imports one or more quantum-vulnerable elliptic-curve syscalls, or embeds
    /// a native ECC signature-verification precompile or ZK ElGamal Proof program ID.
    EccBytecode,
}

impl PostQuantumStatus {
    pub fn label(self) -> &'static str {
        match self {
            PostQuantumStatus::PqReady => "pq_ready",
            PostQuantumStatus::UpgradeAuthorityExposed => "upgrade_authority_exposed",
            PostQuantumStatus::EccBytecode => "ecc_bytecode",
        }
    }
}

/// Upgrade authority posture relevant to post-quantum migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpgradeAuthorityPosture {
    /// No upgrade authority; bytecode is immutable.
    Immutable,
    /// Upgrade authority is on the Ed25519 curve (`Pubkey::is_on_curve() == true`).
    Ed25519Upgradeable,
    /// Upgrade authority is off the Ed25519 curve (`Pubkey::is_on_curve() == false`),
    /// indicating a PDA, multisig, or governance account with no Ed25519 private key.
    PdaOrOffCurveAuthority,
}

impl UpgradeAuthorityPosture {
    pub fn label(self) -> &'static str {
        match self {
            UpgradeAuthorityPosture::Immutable => "immutable",
            UpgradeAuthorityPosture::Ed25519Upgradeable => "ed25519_upgradeable",
            UpgradeAuthorityPosture::PdaOrOffCurveAuthority => "pda_or_off_curve_authority",
        }
    }

    pub fn is_immutable(self) -> bool {
        matches!(self, UpgradeAuthorityPosture::Immutable)
    }

    /// Classifies an optional upgrade authority public key using `Pubkey::is_on_curve()`.
    pub fn from_authority(authority: Option<&Pubkey>) -> Self {
        match authority {
            None => UpgradeAuthorityPosture::Immutable,
            Some(key) if key.is_on_curve() => UpgradeAuthorityPosture::Ed25519Upgradeable,
            Some(_) => UpgradeAuthorityPosture::PdaOrOffCurveAuthority,
        }
    }
}

/// Post-quantum readiness assessment attached to program and ELF reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PostQuantumReadiness {
    pub status: PostQuantumStatus,
    pub upgrade_authority_posture: UpgradeAuthorityPosture,
    pub ecc_syscalls: Vec<String>,
    /// Native ECC signature-verification precompiles whose 32-byte program IDs
    /// are embedded in the ELF.
    pub ecc_precompiles: Vec<String>,
    /// `true` when the ZK ElGamal Proof program ID (`ZkE1Gama1Proof...`) is embedded in the ELF.
    pub uses_zk_elgamal_proof: bool,
    /// Informational signal: `true` when the Instructions sysvar ID
    /// (`Sysvar1nstructions...`) is embedded in the ELF.
    pub uses_instructions_sysvar: bool,
    pub hash_syscalls: Vec<String>,
    pub uses_keccak_p1600: bool,
    pub uses_sha512: bool,
    /// `true` when any `sol_alt_bn128_*` syscall is present.
    pub bn254_exposed: bool,
    /// `true` when the program is `ecc_bytecode` and has no upgrade authority.
    pub immutable_ecc_locked: bool,
    /// Institutional summary of the readiness tier and any migration constraints.
    pub summary: String,
}

#[allow(clippy::too_many_arguments)]
fn readiness_summary(
    status: PostQuantumStatus,
    posture: UpgradeAuthorityPosture,
    ecc_syscalls: &[String],
    ecc_precompiles: &[String],
    uses_zk_elgamal_proof: bool,
    uses_instructions_sysvar: bool,
    bn254_exposed: bool,
    immutable_ecc_locked: bool,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    match status {
        PostQuantumStatus::PqReady => parts.push(
            "Immutable bytecode with no elliptic-curve syscall imports and no embedded ECC precompile or ZK ElGamal Proof program IDs. Does not cover caller Ed25519 signers, fee payers, or uninspected CPI targets."
                .to_string(),
        ),
        PostQuantumStatus::UpgradeAuthorityExposed => match posture {
            UpgradeAuthorityPosture::PdaOrOffCurveAuthority => parts.push(
                "No elliptic-curve syscall imports and no embedded ECC precompile or ZK ElGamal Proof program IDs. The program is upgradeable by an off-curve authority (PDA, multisig, or governance account with no Ed25519 private key); post-quantum posture depends on the controlling program and its signers."
                    .to_string(),
            ),
            UpgradeAuthorityPosture::Ed25519Upgradeable | UpgradeAuthorityPosture::Immutable => parts.push(
                "No elliptic-curve syscall imports and no embedded ECC precompile or ZK ElGamal Proof program IDs. The program remains upgradeable by an on-curve Ed25519 upgrade authority until revoked, moved to a PDA-controlled multisig or smart account, a typed-signer address, or covered by a PQ Key Registry registration once deployed."
                    .to_string(),
            ),
        },
        PostQuantumStatus::EccBytecode => {
            let mut sources = Vec::new();
            if !ecc_syscalls.is_empty() {
                sources.push("elliptic-curve syscall imports");
            }
            if !ecc_precompiles.is_empty() {
                sources.push("embedded native elliptic-curve signature-verification precompile program IDs");
            }
            if uses_zk_elgamal_proof {
                sources.push("embedded ZK ElGamal Proof program ID (Curve25519/Ristretto255)");
            }
            let source = if sources.is_empty() {
                "elliptic-curve verification".to_string()
            } else {
                sources.join(" and ")
            };
            match posture {
                UpgradeAuthorityPosture::Immutable => {
                    parts.push(format!("The deployed bytecode contains {source}."));
                }
                UpgradeAuthorityPosture::Ed25519Upgradeable => {
                    parts.push(format!(
                        "The deployed bytecode contains {source}. The program is upgradeable by an on-curve Ed25519 upgrade authority."
                    ));
                }
                UpgradeAuthorityPosture::PdaOrOffCurveAuthority => {
                    parts.push(format!(
                        "The deployed bytecode contains {source}. The program is upgradeable by an off-curve authority (PDA, multisig, or governance account)."
                    ));
                }
            }
        }
    }
    if immutable_ecc_locked {
        parts.push(
            "Immutable ECC (cannot migrate): the program has no upgrade authority key to compromise, but its elliptic-curve verification is permanently locked in and cannot migrate if the curve weakens."
                .to_string(),
        );
    }
    if bn254_exposed {
        parts.push(
            "BN254 (alt_bn128) exposure: the program uses the alt_bn128 pairing curve, which is quantum-vulnerable; claims of near-term classical weakness are disputed."
                .to_string(),
        );
    }
    if uses_instructions_sysvar {
        parts.push(
            "References the Instructions sysvar (Sysvar1nstructions1111111111111111111111111), which can inspect precompile instructions without embedding a precompile program ID directly."
                .to_string(),
        );
    }
    parts.join(" ")
}

/// Full post-quantum classification with explicit authority posture and ELF scan signals.
pub fn classify_full<'a, I>(
    syscall_names: I,
    posture: UpgradeAuthorityPosture,
    ecc_precompiles: Vec<String>,
    uses_zk_elgamal_proof: bool,
    uses_instructions_sysvar: bool,
) -> PostQuantumReadiness
where
    I: IntoIterator<Item = &'a str>,
{
    let mut ecc: Vec<String> = Vec::new();
    let mut hash: Vec<String> = Vec::new();
    for name in syscall_names {
        if is_ecc_syscall(name) && !ecc.iter().any(|n| n == name) {
            ecc.push(name.to_string());
        }
        if is_hash_syscall(name) && !hash.iter().any(|n| n == name) {
            hash.push(name.to_string());
        }
    }
    ecc.sort();
    hash.sort();
    let mut precompiles = ecc_precompiles;
    precompiles.sort();
    precompiles.dedup();
    let immutable = posture.is_immutable();
    let ecc_present = !ecc.is_empty() || !precompiles.is_empty() || uses_zk_elgamal_proof;
    let status = if ecc_present {
        PostQuantumStatus::EccBytecode
    } else if immutable {
        PostQuantumStatus::PqReady
    } else {
        PostQuantumStatus::UpgradeAuthorityExposed
    };
    let uses_keccak_p1600 = hash.iter().any(|n| n == KECCAK_P1600_SYSCALL);
    let uses_sha512 = hash.iter().any(|n| n == SHA512_SYSCALL);
    let bn254_exposed = ecc.iter().any(|n| is_bn254_syscall(n));
    let immutable_ecc_locked = ecc_present && immutable;
    let summary = readiness_summary(
        status,
        posture,
        &ecc,
        &precompiles,
        uses_zk_elgamal_proof,
        uses_instructions_sysvar,
        bn254_exposed,
        immutable_ecc_locked,
    );
    PostQuantumReadiness {
        status,
        upgrade_authority_posture: posture,
        ecc_syscalls: ecc,
        ecc_precompiles: precompiles,
        uses_zk_elgamal_proof,
        uses_instructions_sysvar,
        hash_syscalls: hash,
        uses_keccak_p1600,
        uses_sha512,
        bn254_exposed,
        immutable_ecc_locked,
        summary,
    }
}

/// Classifies syscall names, embedded precompile program IDs, and an upgrade
/// authority flag into a readiness assessment.
///
/// `immutable` is `true` when the program has no upgrade authority. A standalone
/// `.so` file carries no upgrade authority and is assessed as immutable.
pub fn classify_with_precompiles<'a, I>(
    syscall_names: I,
    immutable: bool,
    ecc_precompiles: Vec<String>,
) -> PostQuantumReadiness
where
    I: IntoIterator<Item = &'a str>,
{
    let posture = if immutable {
        UpgradeAuthorityPosture::Immutable
    } else {
        UpgradeAuthorityPosture::Ed25519Upgradeable
    };
    classify_full(syscall_names, posture, ecc_precompiles, false, false)
}

/// Classifies syscall names and an upgrade authority flag.
///
/// Embedded program IDs are not scanned. Use [`classify_bytes`] or
/// [`classify_bytes_with_authority`] when the ELF bytes are available.
pub fn classify<'a, I>(syscall_names: I, immutable: bool) -> PostQuantumReadiness
where
    I: IntoIterator<Item = &'a str>,
{
    classify_with_precompiles(syscall_names, immutable, Vec::new())
}

/// Classifies syscall names together with a scan of the ELF bytes for embedded
/// native ECC precompile IDs, ZK ElGamal Proof program ID, and Instructions sysvar.
pub fn classify_bytes<'a, I>(
    syscall_names: I,
    immutable: bool,
    elf_bytes: &[u8],
) -> PostQuantumReadiness
where
    I: IntoIterator<Item = &'a str>,
{
    let posture = if immutable {
        UpgradeAuthorityPosture::Immutable
    } else {
        UpgradeAuthorityPosture::Ed25519Upgradeable
    };
    classify_full(
        syscall_names,
        posture,
        detect_ecc_precompiles(elf_bytes),
        detect_zk_elgamal_proof(elf_bytes),
        detect_instructions_sysvar(elf_bytes),
    )
}

/// Classifies syscall names, an optional upgrade authority public key (distinguishing
/// on-curve Ed25519 keys from off-curve PDAs via `Pubkey::is_on_curve()`), and
/// embedded program IDs in `elf_bytes`.
pub fn classify_bytes_with_authority<'a, I>(
    syscall_names: I,
    authority: Option<&Pubkey>,
    elf_bytes: &[u8],
) -> PostQuantumReadiness
where
    I: IntoIterator<Item = &'a str>,
{
    let posture = UpgradeAuthorityPosture::from_authority(authority);
    classify_full(
        syscall_names,
        posture,
        detect_ecc_precompiles(elf_bytes),
        detect_zk_elgamal_proof(elf_bytes),
        detect_instructions_sysvar(elf_bytes),
    )
}

/// Classifies the syscalls of an ELF analysis.
pub fn classify_elf(syscalls: &[crate::elf::SyscallInfo], immutable: bool) -> PostQuantumReadiness {
    classify(syscalls.iter().filter_map(|s| s.name.as_deref()), immutable)
}

/// Classifies the syscalls of an ELF analysis and scans `elf_bytes` for embedded
/// program IDs.
pub fn classify_elf_bytes(
    syscalls: &[crate::elf::SyscallInfo],
    immutable: bool,
    elf_bytes: &[u8],
) -> PostQuantumReadiness {
    classify_bytes(
        syscalls.iter().filter_map(|s| s.name.as_deref()),
        immutable,
        elf_bytes,
    )
}

/// Classifies the syscalls of an ELF analysis with an explicit optional upgrade
/// authority public key and ELF byte scan.
pub fn classify_elf_bytes_with_authority(
    syscalls: &[crate::elf::SyscallInfo],
    authority: Option<&Pubkey>,
    elf_bytes: &[u8],
) -> PostQuantumReadiness {
    classify_bytes_with_authority(
        syscalls.iter().filter_map(|s| s.name.as_deref()),
        authority,
        elf_bytes,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pubkey::find_program_address;

    #[test]
    fn classifies_ecc_syscalls_by_prefix() {
        for name in [
            "sol_secp256k1_recover",
            "sol_alt_bn128_group_op",
            "sol_alt_bn128_compression",
            "sol_alt_bn128_addition",
            "sol_alt_bn128_multiplication",
            "sol_alt_bn128_pairing",
            "sol_curve_validate_point",
            "sol_curve_group_op",
            "sol_curve_multiscalar_mul",
            "sol_curve_pairing_map",
            "sol_curve_decompress",
        ] {
            assert!(is_ecc_syscall(name), "{name} should be ECC");
            assert!(!is_hash_syscall(name), "{name} should not be hash");
        }
        for name in [
            "sol_sha256",
            "sol_sha512",
            "sol_keccak256",
            "sol_blake3",
            "sol_poseidon",
            "sol_keccak_p1600",
            "sol_log_",
            "sol_big_mod_exp",
        ] {
            assert!(!is_ecc_syscall(name), "{name} should not be ECC");
        }
    }

    #[test]
    fn records_sol_sha512_among_hash_syscalls() {
        assert!(HASH_SYSCALLS.contains(&"sol_sha512"));
        let r = classify(["sol_sha512", "sol_log_"], true);
        assert!(r.uses_sha512);
        assert_eq!(r.hash_syscalls, vec!["sol_sha512"]);
        assert_eq!(r.status, PostQuantumStatus::PqReady);
    }

    #[test]
    fn detects_embedded_ecc_precompile_program_ids() {
        let ed = decode_program_id("Ed25519SigVerify111111111111111111111111111").unwrap();
        let secp = decode_program_id("KeccakSecp256k11111111111111111111111111111").unwrap();
        let r1 = decode_program_id("Secp256r1SigVerify1111111111111111111111111").unwrap();

        let mut blob = vec![0u8; 64];
        blob.extend_from_slice(&ed);
        blob.extend_from_slice(&[0xffu8; 16]);
        blob.extend_from_slice(&secp);
        blob.extend_from_slice(&r1);

        let found = detect_ecc_precompiles(&blob);
        assert_eq!(
            found,
            vec!["Ed25519SigVerify", "KeccakSecp256k1", "Secp256r1SigVerify"]
        );

        let r = classify_bytes(["sol_log_"], true, &blob);
        assert_eq!(r.status, PostQuantumStatus::EccBytecode);
        assert!(r.immutable_ecc_locked);
        assert_eq!(r.ecc_precompiles.len(), 3);
        assert!(r.summary.contains("Immutable ECC"));
    }

    #[test]
    fn detects_zk_elgamal_proof_and_instructions_sysvar() {
        let zk = decode_program_id(ZK_ELGAMAL_PROOF_PROGRAM).unwrap();
        let sysvar = decode_program_id(INSTRUCTIONS_SYSVAR).unwrap();

        let mut zk_blob = vec![0u8; 32];
        zk_blob.extend_from_slice(&zk);
        assert!(detect_zk_elgamal_proof(&zk_blob));
        assert!(!detect_instructions_sysvar(&zk_blob));

        let zk_res = classify_bytes(["sol_log_"], true, &zk_blob);
        assert_eq!(zk_res.status, PostQuantumStatus::EccBytecode);
        assert!(zk_res.uses_zk_elgamal_proof);
        assert!(!zk_res.uses_instructions_sysvar);
        assert!(zk_res.immutable_ecc_locked);
        assert!(zk_res.summary.contains("ZK ElGamal Proof"));

        // Instructions sysvar alone is informational and does not force ecc_bytecode.
        let mut sysvar_blob = vec![0u8; 16];
        sysvar_blob.extend_from_slice(&sysvar);
        assert!(!detect_zk_elgamal_proof(&sysvar_blob));
        assert!(detect_instructions_sysvar(&sysvar_blob));

        let sysvar_res = classify_bytes(["sol_log_"], true, &sysvar_blob);
        assert_eq!(sysvar_res.status, PostQuantumStatus::PqReady);
        assert!(!sysvar_res.uses_zk_elgamal_proof);
        assert!(sysvar_res.uses_instructions_sysvar);
        assert!(sysvar_res.summary.contains("Instructions sysvar"));
    }

    #[test]
    fn distinguishes_on_curve_ed25519_and_off_curve_pda_upgrade_authorities() {
        // Token program ID is on the Ed25519 curve.
        let on_curve = Pubkey::parse("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA").unwrap();
        assert!(on_curve.is_on_curve());
        // Derive a PDA guaranteed to be off-curve.
        let (off_curve, _) = find_program_address(&[b"authority"], &on_curve).unwrap();
        assert!(!off_curve.is_on_curve());

        let r_on = classify_bytes_with_authority(["sol_sha256"], Some(&on_curve), &[]);
        assert_eq!(r_on.status, PostQuantumStatus::UpgradeAuthorityExposed);
        assert_eq!(
            r_on.upgrade_authority_posture,
            UpgradeAuthorityPosture::Ed25519Upgradeable
        );
        assert!(r_on.summary.contains("on-curve Ed25519 upgrade authority"));

        let r_off = classify_bytes_with_authority(["sol_sha256"], Some(&off_curve), &[]);
        assert_eq!(r_off.status, PostQuantumStatus::UpgradeAuthorityExposed);
        assert_eq!(
            r_off.upgrade_authority_posture,
            UpgradeAuthorityPosture::PdaOrOffCurveAuthority
        );
        assert!(r_off.summary.contains("off-curve authority"));
        assert!(!r_off.summary.contains("Ed25519 upgrade authority"));

        let r_imm = classify_bytes_with_authority(["sol_sha256"], None, &[]);
        assert_eq!(r_imm.status, PostQuantumStatus::PqReady);
        assert_eq!(
            r_imm.upgrade_authority_posture,
            UpgradeAuthorityPosture::Immutable
        );
        assert!(r_imm
            .summary
            .contains("Does not cover caller Ed25519 signers"));
    }

    #[test]
    fn marks_bn254_exposure_as_disputed_classical_claim() {
        let r = classify(["sol_alt_bn128_pairing"], false);
        assert!(r.bn254_exposed);
        assert!(!r.immutable_ecc_locked);
        assert_eq!(r.status, PostQuantumStatus::EccBytecode);
        assert!(r.summary.contains("BN254"));
        assert!(r.summary.contains("disputed"));

        let locked = classify(["sol_alt_bn128_group_op"], true);
        assert!(locked.bn254_exposed);
        assert!(locked.immutable_ecc_locked);
        assert_eq!(
            locked.upgrade_authority_posture,
            UpgradeAuthorityPosture::Immutable
        );
        assert!(locked.summary.contains("Immutable ECC"));
    }

    #[test]
    fn assigns_post_quantum_status_tiers() {
        let ready = classify(["sol_log_", "sol_sha256"], true);
        assert_eq!(ready.status, PostQuantumStatus::PqReady);
        assert_eq!(
            ready.upgrade_authority_posture,
            UpgradeAuthorityPosture::Immutable
        );
        assert_eq!(ready.hash_syscalls, vec!["sol_sha256"]);
        assert!(ready.ecc_syscalls.is_empty());
        assert!(!ready.uses_keccak_p1600);

        let exposed = classify(["sol_keccak256", "sol_blake3", "sol_keccak256"], false);
        assert_eq!(exposed.status, PostQuantumStatus::UpgradeAuthorityExposed);
        assert_eq!(
            exposed.upgrade_authority_posture,
            UpgradeAuthorityPosture::Ed25519Upgradeable
        );
        assert_eq!(exposed.hash_syscalls, vec!["sol_blake3", "sol_keccak256"]);

        // ECC imports take precedence over immutability.
        let ecc = classify(
            [
                "sol_secp256k1_recover",
                "sol_curve_group_op",
                "sol_keccak_p1600",
                "sol_poseidon",
            ],
            true,
        );
        assert_eq!(ecc.status, PostQuantumStatus::EccBytecode);
        assert_eq!(
            ecc.ecc_syscalls,
            vec!["sol_curve_group_op", "sol_secp256k1_recover"]
        );
        assert_eq!(ecc.hash_syscalls, vec!["sol_keccak_p1600", "sol_poseidon"]);
        assert!(ecc.uses_keccak_p1600);

        let json = serde_json::to_value(&ecc).unwrap();
        assert_eq!(json["status"], "ecc_bytecode");
        assert_eq!(json["upgrade_authority_posture"], "immutable");
        assert_eq!(json["immutable_ecc_locked"], true);
        assert_eq!(json["ecc_precompiles"], serde_json::json!([]));
        assert_eq!(json["uses_zk_elgamal_proof"], false);
        assert_eq!(json["uses_instructions_sysvar"], false);
    }
}
