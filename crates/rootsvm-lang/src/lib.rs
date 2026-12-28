//! RootSVM language (`.rsvm`) compiler.
//!
//! Compiles a single `.rsvm` source file into:
//! - A deterministic minimal sBPF ELF64 shared object (`.so`) with zero panic/abort syscalls.
//! - A self-contained Lean 4 proof and model file (`.lean`).
//! - A JSON build receipt binding source, ELF, and Lean digests together.

pub mod ast;
pub mod checker;
pub mod error;
pub mod lean;
pub mod lexer;
pub mod parser;
pub mod sbpf;

pub use checker::{check_program, AccountLayout, CheckedProgram, FieldLayout};
pub use error::{LangError, Span};
pub use lean::emit_lean;
pub use parser::parse_program;
pub use sbpf::emit_sbpf_elf;

use rootsvm_audit::hash::sha256_hex;
use serde::{Deserialize, Serialize};

/// Deterministic build receipt emitted alongside the `.so` and `.lean` artifacts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileReceipt {
    pub program_name: String,
    pub sbpf_version: String,
    pub source_sha256: String,
    pub elf_sha256: String,
    pub lean_sha256: String,
    pub elf_size: usize,
    pub instructions: Vec<String>,
    pub accounts: Vec<AccountLayout>,
    pub declared_syscalls: Vec<String>,
    pub emitted_syscalls: Vec<String>,
}

/// Complete compiler output for a `.rsvm` program.
#[derive(Debug, Clone)]
pub struct CompileOutput {
    pub elf_bytes: Vec<u8>,
    pub lean_source: String,
    pub receipt: CompileReceipt,
}

/// Parses and statically checks a `.rsvm` source string without emitting artifacts.
pub fn check_source(src: &str) -> Result<CheckedProgram, LangError> {
    let program = parse_program(src)?;
    check_program(program)
}

/// Parses, checks, and compiles a `.rsvm` source string to sBPF ELF64, Lean 4, and a receipt.
pub fn compile_source(src: &str) -> Result<CompileOutput, LangError> {
    let checked = check_source(src)?;
    let lean_source = emit_lean(&checked);
    let elf_bytes = emit_sbpf_elf(&checked)?;

    if checked.program.pq_safe {
        let embedded_ecc = rootsvm_audit::post_quantum::detect_ecc_precompiles(&elf_bytes);
        if !embedded_ecc.is_empty() {
            return Err(LangError::Check {
                span: checked.program.span,
                message: format!(
                    "pq_safe program '{}' emitted ELF containing embedded ECC precompile program ID(s): {}",
                    checked.program.name,
                    embedded_ecc.join(", ")
                ),
            });
        }
        if rootsvm_audit::post_quantum::detect_zk_elgamal_proof(&elf_bytes) {
            return Err(LangError::Check {
                span: checked.program.span,
                message: format!(
                    "pq_safe program '{}' emitted ELF containing embedded ZK ElGamal Proof program ID",
                    checked.program.name
                ),
            });
        }
    }

    let source_sha256 = sha256_hex(src.as_bytes());
    let elf_sha256 = sha256_hex(&elf_bytes);
    let lean_sha256 = sha256_hex(lean_source.as_bytes());

    let receipt = CompileReceipt {
        program_name: checked.program.name.clone(),
        sbpf_version: checked.program.sbpf_version.label().to_string(),
        source_sha256,
        elf_sha256,
        lean_sha256,
        elf_size: elf_bytes.len(),
        instructions: checked
            .program
            .instructions
            .iter()
            .map(|i| i.name.clone())
            .collect(),
        accounts: checked.layouts.values().cloned().collect(),
        declared_syscalls: checked.declared_syscalls.clone(),
        emitted_syscalls: checked.used_syscalls.clone(),
    };

    Ok(CompileOutput {
        elf_bytes,
        lean_source,
        receipt,
    })
}
