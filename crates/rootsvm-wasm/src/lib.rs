//! WebAssembly bindings for the RootSVM language (`.rsvm`) compiler.
//!
//! Exposes a minimal linear-memory C ABI so browsers can compile `.rsvm` programs
//! directly into deterministic sBPF v3 ELF64 binaries, Lean 4 proofs, receipts,
//! and ELF analysis reports with zero runtime dependencies.

use base64::Engine;
use rootsvm_audit::elf::{analyze_elf, ElfAnalysis};
use rootsvm_lang::{compile_source, CompileReceipt};
use serde::Serialize;

#[derive(Serialize)]
struct CompileResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    elf_base64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lean_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt: Option<CompileReceipt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    elf_analysis: Option<ElfAnalysis>,
}

/// Compiles a `.rsvm` source string and returns a JSON-encoded result object.
pub fn compile_rsvm_json(src: &str) -> String {
    let resp = match compile_source(src) {
        Ok(out) => {
            let elf_base64 = base64::engine::general_purpose::STANDARD.encode(&out.elf_bytes);
            let source_label = format!("{}.so", out.receipt.program_name);
            let elf_analysis = analyze_elf(&out.elf_bytes, source_label, None, None).ok();
            CompileResponse {
                ok: true,
                error: None,
                elf_base64: Some(elf_base64),
                lean_source: Some(out.lean_source),
                receipt: Some(out.receipt),
                elf_analysis,
            }
        }
        Err(err) => CompileResponse {
            ok: false,
            error: Some(err.to_string()),
            elf_base64: None,
            lean_source: None,
            receipt: None,
            elf_analysis: None,
        },
    };
    serde_json::to_string(&resp)
        .unwrap_or_else(|e| format!(r#"{{"ok":false,"error":{:?}}}"#, e.to_string()))
}

/// Allocates a buffer of `len` bytes in linear memory for host-to-WASM input.
#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// Frees a buffer previously allocated by `alloc` or returned by `compile_rsvm`.
///
/// # Safety
/// `ptr` must have been returned by `alloc` or `compile_rsvm` with capacity `len`.
#[no_mangle]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    let _ = Vec::from_raw_parts(ptr, 0, len);
}

/// Compiles UTF-8 `.rsvm` source bytes at `(ptr, len)` and returns a packed
/// `u64` with the output JSON pointer in the low 32 bits and byte length in the high 32 bits.
///
/// # Safety
/// `ptr` must point to `len` valid bytes in linear memory.
#[no_mangle]
pub unsafe extern "C" fn compile_rsvm(ptr: *const u8, len: usize) -> u64 {
    let slice = if ptr.is_null() || len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(ptr, len)
    };
    let json = match std::str::from_utf8(slice) {
        Ok(src) => compile_rsvm_json(src),
        Err(err) => {
            let resp = CompileResponse {
                ok: false,
                error: Some(format!("invalid UTF-8 source: {err}")),
                elf_base64: None,
                lean_source: None,
                receipt: None,
                elf_analysis: None,
            };
            serde_json::to_string(&resp)
                .unwrap_or_else(|_| r#"{"ok":false,"error":"serialization failed"}"#.to_string())
        }
    };
    let mut bytes = json.into_bytes();
    bytes.shrink_to_fit();
    let out_ptr = bytes.as_mut_ptr() as u32;
    let out_len = bytes.len() as u32;
    std::mem::forget(bytes);
    (u64::from(out_len) << 32) | u64::from(out_ptr)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAULT_SRC: &str = include_str!("../../../examples/vault_v1.rsvm");

    #[test]
    fn compiles_vault_v1_to_json_with_elf_and_lean() {
        let json = compile_rsvm_json(VAULT_SRC);
        let v: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        assert_eq!(v["ok"], true);
        assert!(v["error"].is_null());
        assert_eq!(v["receipt"]["program_name"], "vault_v1");
        assert_eq!(v["receipt"]["sbpf_version"], "v3");
        assert!(v["receipt"]["elf_size"].as_u64().unwrap() >= 1024);
        assert_eq!(v["elf_analysis"]["sbpf_version"], "v3");
        assert_eq!(v["elf_analysis"]["capabilities"]["uses_panic"], false);
        assert!(v["lean_source"]
            .as_str()
            .unwrap()
            .contains("Vault_invariant"));
        let raw = base64::engine::general_purpose::STANDARD
            .decode(v["elf_base64"].as_str().unwrap())
            .expect("valid base64");
        assert_eq!(raw.len() as u64, v["receipt"]["elf_size"].as_u64().unwrap());
        assert!(v["elf_analysis"]["strict_v3_issues"].is_null());
        assert_eq!(&raw[0..4], b"\x7fELF");
    }

    #[test]
    fn reports_compile_error_for_forbidden_panic_syscall() {
        let bad = r#"
program bad_panic {
  sbpf v3;
  syscalls { sol_panic_ }
  instruction run(signer auth: Account) -> Result<(), u64> {
    ok
  }
}
"#;
        let json = compile_rsvm_json(bad);
        let v: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        assert_eq!(v["ok"], false);
        assert!(v["error"].as_str().unwrap().contains("sol_panic_"));
    }
}
