//! RootSVM attestation registry.
//!
//! Records bytecode hash commitments for programs deployed with the BPF
//! Upgradeable Loader, and attestations that verifiers write against those
//! commitments. Records are never closed.

#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};

pub mod error;
pub mod instruction;
pub mod processor;
pub mod state;

#[cfg(all(
    feature = "bpf-entrypoint",
    any(target_os = "solana", target_arch = "bpf")
))]
mod entrypoint {
    pinocchio::program_entrypoint!(crate::process_instruction, 16);
    pinocchio::no_allocator!();
    pinocchio::nostd_panic_handler!();
}

/// Placeholder program id, the SHA-256 of the ASCII string
/// "rootsvm-registry placeholder program id". No keypair exists for it.
/// Replace it with the real program id before deploying.
pub const ID: Address = Address::new_from_array([
    187, 13, 24, 130, 211, 169, 247, 138, 153, 170, 40, 136, 179, 20, 166, 217, 23, 165, 173, 237,
    91, 158, 21, 154, 78, 38, 228, 165, 103, 119, 117, 177,
]);

/// BPF Upgradeable Loader, `BPFLoaderUpgradeab1e11111111111111111111111`.
pub const LOADER_ID: Address = Address::new_from_array([
    2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43, 0, 194, 185, 61, 22,
    193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0,
]);

/// System program, `11111111111111111111111111111111`.
pub const SYSTEM_PROGRAM_ID: Address = Address::new_from_array([0; 32]);

#[cfg(all(
    feature = "bpf-entrypoint",
    any(target_os = "solana", target_arch = "bpf")
))]
solana_security_txt::security_txt! {
    name: "RootSVM Registry",
    project_url: "https://rootsvm.com",
    contacts: "link:https://github.com/JG21OX/rootsvm/security/advisories/new,email:hello@countyroot.com",
    policy: "https://github.com/JG21OX/rootsvm/blob/main/SECURITY.md",
    source_code: "https://github.com/JG21OX/rootsvm",
    preferred_languages: "en",
    auditors: "None"
}

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    if program_id != &ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    match data.split_first() {
        Some((&instruction::COMMIT, rest)) => processor::commit(program_id, accounts, rest),
        Some((&instruction::ATTEST, rest)) => processor::attest(program_id, accounts, rest),
        Some((&instruction::REVOKE_ATTESTATION, rest)) => {
            processor::revoke_attestation(program_id, accounts, rest)
        }
        _ => Err(ProgramError::InvalidInstructionData),
    }
}
