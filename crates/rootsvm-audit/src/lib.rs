//! RootSVM audit library.
//!
//! Read-only checks of deployed Solana programs:
//!
//! - BPF Upgradeable Loader decoding, including the upgrade authority option byte.
//! - Padded and stripped SHA-256 of the ProgramData ELF region.
//! - Pure-Rust sBPF ELF64 analysis and Solana syscall hash decoding.
//! - Local-vs-on-chain `.so` build verification.
//! - SPL Token and Token-2022 mint authorities and Metaplex Token Metadata mutability.
//! - Lean Client receipt lookup with strict program-address attribution.
//! - Gap classification and JSON or Markdown reports.

#[cfg(feature = "network")]
pub mod audit;
pub mod elf;
#[cfg(feature = "network")]
pub mod gap;
pub mod hash;
#[cfg(feature = "network")]
pub mod lean;
pub mod loader;
pub mod mint;
pub mod post_quantum;
pub mod pubkey;
#[cfg(feature = "network")]
pub mod report;
#[cfg(feature = "network")]
pub mod rpc;
pub mod syscalls;
#[cfg(feature = "network")]
pub mod verified_build;
#[cfg(feature = "network")]
pub mod verify;

#[cfg(feature = "network")]
pub use audit::{AuditError, AuditOptions, AuditReport, Auditor, Manifest, ProgramTarget};
pub use elf::{analyze_elf, ElfAnalysis, ElfCapabilities, ElfError, ElfSummary, SbpfVersion};
#[cfg(feature = "network")]
pub use gap::{classify, GapClass};
pub use post_quantum::{PostQuantumReadiness, PostQuantumStatus, UpgradeAuthorityPosture};
pub use pubkey::Pubkey;
#[cfg(feature = "network")]
pub use verify::{BuildMatchStatus, VerifyBuildReport};
