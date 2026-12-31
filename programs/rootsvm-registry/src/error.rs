//! Program-specific errors.

use pinocchio::error::ProgramError;

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistryError {
    /// The target program or its ProgramData account is not a valid BPF
    /// Upgradeable Loader account.
    InvalidTarget = 0,
    /// The ProgramData account is not the one named by the target program.
    ProgramDataMismatch = 1,
    /// The target is upgradeable and the authority did not sign or is not the
    /// upgrade authority.
    InvalidUpgradeAuthority = 2,
    /// The bytecode hash is all zeros.
    ZeroBytecodeHash = 3,
    /// The account is not the PDA derived from the expected seeds.
    InvalidPda = 4,
    /// The evidence URI is not valid UTF-8 or does not use an accepted scheme.
    InvalidEvidenceUri = 5,
    /// Neither an evidence URI nor an evidence hash was given.
    MissingEvidence = 6,
    /// The signer is not the verifier that wrote the attestation.
    NotAttestationVerifier = 7,
    /// The attestation is already revoked.
    AlreadyRevoked = 8,
}

impl From<RegistryError> for ProgramError {
    fn from(error: RegistryError) -> Self {
        ProgramError::Custom(error as u32)
    }
}
