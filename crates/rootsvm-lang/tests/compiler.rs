use rootsvm_audit::elf::analyze_elf;
use rootsvm_audit::syscalls::SyscallCategory;
use rootsvm_audit::SbpfVersion;
use rootsvm_lang::lexer::{tokenize, TokenKind};
use rootsvm_lang::{check_source, compile_source, parse_program, LangError};

const VAULT_NO_LOG: &str = r#"
program vault_v1 {
  sbpf v3;
  syscalls { sol_log_ }

  account Vault {
    authority: pubkey,
    balance: u64,
    invariant balance >= 0
  }

  instruction deposit(
    signer authority: Account,
    mut vault: Account<Vault, owner = self>,
    amount: u64,
  ) -> Result<(), u64>
    requires authority.key == vault.authority
    requires amount > 0
    ensures  vault.balance == old(vault.balance) + amount
  {
    vault.balance = checked_add(vault.balance, amount) else fail 1;
    ok
  }

  instruction withdraw(
    signer authority: Account,
    mut vault: Account<Vault, owner = self>,
    amount: u64,
  ) -> Result<(), u64>
    requires authority.key == vault.authority
    requires amount > 0 && amount <= vault.balance
    ensures  vault.balance == old(vault.balance) - amount
  {
    vault.balance = checked_sub(vault.balance, amount) else fail 2;
    ok
  }
}
"#;

#[test]
fn lexer_tracks_spans_and_tokens() {
    let tokens = tokenize(
        "program p {
  sbpf v3;
  // comment
  ok
}",
    )
    .unwrap();
    assert_eq!(tokens[0].kind, TokenKind::Program);
    assert_eq!(tokens[0].span.line, 1);
    assert_eq!(tokens[0].span.col, 1);
    assert_eq!(tokens[3].kind, TokenKind::Sbpf);
    assert_eq!(tokens[3].span.line, 2);
    assert_eq!(tokens[3].span.col, 3);
    assert!(tokens.iter().any(|t| t.kind == TokenKind::Ok));
}

#[test]
fn parser_parses_vault_v1_example() {
    let src = include_str!("../../../examples/vault_v1.rsvm");
    let prog = parse_program(src).expect("examples/vault_v1.rsvm should parse");
    assert_eq!(prog.name, "vault_v1");
    assert_eq!(prog.accounts.len(), 1);
    assert_eq!(prog.instructions.len(), 2);
    assert_eq!(prog.instructions[0].name, "deposit");
    assert_eq!(prog.instructions[1].name, "withdraw");
}

#[test]
fn checker_computes_deterministic_account_layout() {
    let checked = check_source(VAULT_NO_LOG).expect("vault should check");
    let vault = checked.layouts.get("Vault").expect("Vault layout");
    assert_eq!(vault.total_size, 40); // 32 (pubkey) + 8 (u64)
    assert_eq!(vault.fields[0].name, "authority");
    assert_eq!(vault.fields[0].offset, 0);
    assert_eq!(vault.fields[0].size, 32);
    assert_eq!(vault.fields[1].name, "balance");
    assert_eq!(vault.fields[1].offset, 32);
    assert_eq!(vault.fields[1].size, 8);
}

#[test]
fn checker_rejects_missing_mut_on_assignment() {
    let src = r#"
program bad_mut {
  sbpf v3;
  account Vault { balance: u64 }
  instruction inc(vault: Account<Vault, owner = self>, amount: u64) -> Result<(), u64> {
    vault.balance = checked_add(vault.balance, amount) else fail 1;
    ok
  }
}
"#;
    let err = check_source(src).unwrap_err();
    assert!(matches!(err, LangError::Check { .. }));
    assert!(err.to_string().contains("mut"), "unexpected error: {err}");
}

#[test]
fn checker_rejects_missing_owner_self_on_mutation() {
    let src = r#"
program bad_owner {
  sbpf v3;
  account Vault { balance: u64 }
  instruction inc(mut vault: Account<Vault>, amount: u64) -> Result<(), u64> {
    vault.balance = checked_add(vault.balance, amount) else fail 1;
    ok
  }
}
"#;
    let err = check_source(src).unwrap_err();
    assert!(matches!(err, LangError::Check { .. }));
    assert!(
        err.to_string().contains("owner = self"),
        "unexpected error: {err}"
    );
}

#[test]
fn checker_rejects_forbidden_panic_and_abort_syscalls() {
    for forbidden in ["sol_panic_", "abort"] {
        let src = format!("program bad_sc {{ sbpf v3; syscalls {{ {forbidden} }} }}");
        let err = check_source(&src).unwrap_err();
        assert!(matches!(err, LangError::Check { .. }));
        assert!(
            err.to_string().contains("forbidden panic/abort syscall"),
            "unexpected error for {forbidden}: {err}"
        );
    }
}

#[test]
fn checker_rejects_unknown_syscall() {
    let src = "program bad_sc { sbpf v3; syscalls { sol_nonexistent_syscall_ } }";
    let err = check_source(src).unwrap_err();
    assert!(matches!(err, LangError::Check { .. }));
    assert!(
        err.to_string().contains("unknown syscall"),
        "unexpected error: {err}"
    );
}

#[test]
fn checker_rejects_undeclared_sol_log() {
    let src = r#"
program bad_log {
  sbpf v3;
  syscalls {}
  instruction ping() -> Result<(), u64> {
    log("ping");
    ok
  }
}
"#;
    let err = check_source(src).unwrap_err();
    assert!(matches!(err, LangError::Check { .. }));
    assert!(
        err.to_string().contains("sol_log_"),
        "unexpected error: {err}"
    );
}

#[test]
fn checker_rejects_type_mismatch_and_old_outside_ensures() {
    let bad_ty = r#"
program bad_ty {
  sbpf v3;
  account Vault { authority: pubkey, balance: u64 }
  instruction f(mut vault: Account<Vault, owner = self>) -> Result<(), u64> {
    vault.balance = true;
    ok
  }
}
"#;
    let err = check_source(bad_ty).unwrap_err();
    assert!(err.to_string().contains("type mismatch"), "{err}");

    let bad_old = r#"
program bad_old {
  sbpf v3;
  account Vault { balance: u64 }
  instruction f(mut vault: Account<Vault, owner = self>) -> Result<(), u64>
    requires old(vault.balance) > 0
  {
    ok
  }
}
"#;
    let err = check_source(bad_old).unwrap_err();
    assert!(err.to_string().contains("old(...)"), "{err}");
}

#[test]
fn lean_emitter_outputs_valid_module_and_theorems() {
    let src = include_str!("../../../examples/vault_v1.rsvm");
    let out = compile_source(src).expect("compile should succeed");
    let lean = &out.lean_source;

    assert!(lean.contains("namespace vault_v1"));
    assert!(lean.contains("structure Pubkey"));
    assert!(lean.contains("structure Vault"));
    assert!(lean.contains("def Vault_invariant"));
    assert!(lean.contains("def deposit"));
    assert!(lean.contains("def withdraw"));
    assert!(lean.contains("theorem deposit_preserves_invariants"));
    assert!(lean.contains("theorem deposit_postconditions"));
    assert!(lean.contains("theorem withdraw_preserves_invariants"));
    assert!(lean.contains("theorem withdraw_postconditions"));
    assert!(lean.contains("end vault_v1"));
    assert!(!lean.contains("axiom "));
}

#[test]
fn emitted_vault_v1_elf_passes_rootsvm_audit_and_is_deterministic() {
    let src = include_str!("../../../examples/vault_v1.rsvm");
    let out1 = compile_source(src).expect("first compile should succeed");
    let out2 = compile_source(src).expect("second compile should succeed");

    // Deterministic build: byte-for-byte identical across runs.
    assert_eq!(out1.elf_bytes, out2.elf_bytes);
    assert_eq!(out1.lean_source, out2.lean_source);
    assert_eq!(out1.receipt.elf_sha256, out2.receipt.elf_sha256);
    assert_eq!(out1.receipt.lean_sha256, out2.receipt.lean_sha256);

    // Inspect emitted ELF using rootsvm-audit's pure-Rust ELF64 parser.
    let analysis =
        analyze_elf(&out1.elf_bytes, "vault_v1.so", None, None).expect("ELF must parse cleanly");

    assert_eq!(analysis.sbpf_version, SbpfVersion::V3);
    assert_eq!(analysis.e_flags, 3);
    assert!(!analysis.capabilities.uses_panic);
    assert!(analysis.capabilities.unknown_syscalls.is_empty());
    assert_eq!(analysis.trailing_bytes, 0);

    // sol_log_ is invoked twice (deposit + withdraw) and must be decoded directly from .text.
    assert_eq!(analysis.syscalls.len(), 1);
    assert_eq!(analysis.syscalls[0].name.as_deref(), Some("sol_log_"));
    assert_eq!(analysis.syscalls[0].category, SyscallCategory::Logging);
    assert_eq!(analysis.syscalls[0].call_sites, 2);
}

#[test]
fn emitted_no_log_program_has_zero_syscalls() {
    let out = compile_source(VAULT_NO_LOG).expect("compile should succeed");
    let analysis =
        analyze_elf(&out.elf_bytes, "vault_no_log.so", None, None).expect("ELF must parse cleanly");

    assert_eq!(analysis.sbpf_version, SbpfVersion::V3);
    assert!(!analysis.capabilities.uses_panic);
    assert!(analysis.syscalls.is_empty());
}

const PQ_VAULT: &str = include_str!("../../../examples/pq_vault_v1.rsvm");

#[test]
fn pq_safe_example_compiles_to_strict_pq_ready_sbpf_v3() {
    let out = compile_source(PQ_VAULT).expect("pq vault compiles");
    let again = compile_source(PQ_VAULT).expect("pq vault compiles again");
    assert_eq!(out.elf_bytes, again.elf_bytes, "deterministic ELF");
    let analysis = analyze_elf(&out.elf_bytes, "pq_vault_v1.so", None, None).unwrap();
    assert_eq!(analysis.sbpf_version, SbpfVersion::V3);
    assert_eq!(analysis.machine, 247, "strict sBPF v3 requires EM_BPF (247)");
    assert_eq!(analysis.entry_point, 0x1_0000_0000);
    assert!(
        analysis.strict_v3_issues.is_empty(),
        "unexpected strict v3 issues: {:?}",
        analysis.strict_v3_issues
    );
    assert!(analysis.sections.iter().any(|s| s.name == ".rodata"));
    assert!(analysis.sections.iter().any(|s| s.name == ".text"));
    assert!(out.lean_source.contains("s.balance <= s.max_balance"));
    assert!(!out.lean_source.contains("sorry"));
    assert!(analysis.sections.iter().any(|s| s.name == ".rodata"));
    assert!(analysis.sections.iter().any(|s| s.name == ".text"));
    let pq = &analysis.post_quantum;
    assert_eq!(pq.status.label(), "pq_ready");
    assert!(pq.ecc_syscalls.is_empty());
    assert!(out.lean_source.contains("theorem pq_safe : eccSyscalls = []"));
    assert!(out.lean_source.contains("s.balance <= s.max_balance"));
    assert!(!out.lean_source.contains("pq_safe_off_curve_signer_independent"));
    assert!(!out.lean_source.contains("sorry"));
}

#[test]
fn pq_safe_rejects_elliptic_curve_syscalls() {
    for ecc in [
        "sol_secp256k1_recover",
        "sol_alt_bn128_group_op",
        "sol_curve_validate_point",
    ] {
        let src = format!(
            "program p {{\n  sbpf v3;\n  pq_safe;\n  syscalls {{ sol_log_, {ecc} }}\n  instruction run(signer a: Account) -> Result<(), u64> {{\n    ok\n  }}\n}}\n"
        );
        let err = check_source(&src).expect_err("pq_safe must reject ECC syscalls");
        let msg = err.to_string();
        assert!(msg.contains("pq_safe"), "{msg}");
        assert!(msg.contains(ecc), "{msg}");

        // Without the directive the same declaration is accepted.
        let ok_src = src.replace("  pq_safe;\n", "");
        check_source(&ok_src).expect("non-pq_safe program may declare ECC syscalls");
    }
}

#[test]
fn programs_without_pq_safe_do_not_emit_pq_safe_theorem() {
    let out = compile_source(VAULT_NO_LOG).unwrap();
    assert!(!out.lean_source.contains("theorem pq_safe"));
}

#[test]
fn pq_safe_rejects_embedded_ecc_precompile_and_zk_elgamal_ids() {
    for addr in [
        "Ed25519SigVerify111111111111111111111111111",
        "KeccakSecp256k11111111111111111111111111111",
        "Secp256r1SigVerify1111111111111111111111111",
        "ZkE1Gama1Proof11111111111111111111111111111",
    ] {
        let src = format!(
            "program p {{\n  sbpf v3;\n  pq_safe;\n  syscalls {{ sol_log_ }}\n  instruction run(signer a: Account) -> Result<(), u64> {{\n    log(\"calls {addr}\");\n    ok\n  }}\n}}\n"
        );
        let err = check_source(&src).expect_err("pq_safe must reject embedded ECC/ZK IDs");
        let msg = err.to_string();
        assert!(msg.contains("pq_safe"), "{msg}");
        assert!(msg.contains(addr), "{msg}");
    }
}

#[test]
fn emitted_v3_elf_has_strict_simd0189_headers() {
    let src = include_str!("../../../examples/vault_v1.rsvm");
    let out = compile_source(src).expect("vault_v1 compiles");
    let analysis = analyze_elf(&out.elf_bytes, "vault_v1.so", None, None).unwrap();
    assert_eq!(analysis.machine, 247, "strict sBPF v3 requires EM_BPF (247)");
    assert_eq!(analysis.entry_point, 0x1_0000_0000);
    assert!(
        analysis.strict_v3_issues.is_empty(),
        "unexpected strict v3 issues: {:?}",
        analysis.strict_v3_issues
    );

    // No-rodata program must also pass strict v3 header checks (1 PHDR).
    let no_log = compile_source(VAULT_NO_LOG).expect("no-log compiles");
    let a2 = analyze_elf(&no_log.elf_bytes, "vault_no_log.so", None, None).unwrap();
    assert_eq!(a2.machine, 247);
    assert_eq!(a2.entry_point, 0x1_0000_0000);
    assert!(a2.strict_v3_issues.is_empty(), "{:?}", a2.strict_v3_issues);
}

#[test]
fn tier1_codegen_nested_exprs_locals_widths_lddw_pubkey_and_if_else() {
    let src = r#"
program tier1_features {
  sbpf v3;
  syscalls { sol_log_ }

  account State {
    owner_key: pubkey,
    val: u64,
    w: u32,
    b: u8,
    flag: bool,
    invariant val >= 0
  }

  instruction update(
    signer authority: Account,
    mut st: Account<State, owner = self>,
    a: u64,
    b: u64,
    c: u64,
    w: u32,
    byte_v: u8,
    f: bool,
  ) -> Result<(), u64>
    requires authority.key == st.owner_key
    ensures  st.val == a + (b + c)
  {
    if a == 0 {
      fail 9;
    } else {
      let t1: u64 = a + (b + c);
      let t2: u64 = (a + b) + (b + c);
      let big: u64 = 5000000000;
      let k: pubkey = authority.key;
      st.owner_key = k;
      st.val = t1;
      st.w = w;
      st.b = byte_v;
      st.flag = f;
      log("updated");
      ok
    }
  }
}
"#;
    let out = compile_source(src).expect("tier1_features compiles");
    let analysis = analyze_elf(&out.elf_bytes, "tier1_features.so", None, None).unwrap();
    assert!(analysis.strict_v3_issues.is_empty(), "{:?}", analysis.strict_v3_issues);
    assert!(!out.lean_source.contains("sorry"), "Lean output must not contain sorry");
    assert!(out.lean_source.contains("w0 : UInt64"), "Pubkey must be 32-byte 4-word struct");
    assert!(out.lean_source.contains("Except.error 9"), "if/else fail must short-circuit");
    assert!(
        !out.lean_source.contains("unfold update checked_add checked_sub"),
        "must only unfold helpers actually used in the body"
    );
}
