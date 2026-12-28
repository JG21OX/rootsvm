# RootSVM Language Specification (v0.1)

The RootSVM language (`.rsvm`) is a small, Solana-native language designed so that account safety rules, formal specifications, Lean 4 proof obligations, and minimal sBPF `v3` bytecode are compiled together from a single source file.

## Design Goals

- **Zero panics by construction:** No heap allocation, no `unwrap()`, and no unchecked arithmetic. Every failure path returns an explicit `u64` error code via `fail <code>`, so emitted binaries contain zero `sol_panic_` or `abort` syscalls.
- **Typed account contracts:** Signer requirements, mutability (`mut`), account schemas, and program ownership (`owner = self`) are checked at compile time.
- **Explicit syscall allowlist:** Programs declare their permitted syscalls in a `syscalls { ... }` block. Panic/abort syscalls are rejected at compile time, and any instruction using `log(...)` requires `sol_log_` to be declared.
- **Single AST, dual output:** `rootsvm compile` emits a deterministic sBPF ELF64 (`.so`), a self-contained Lean 4 proof module (`.lean`), and a JSON build receipt (`.receipt.json`) binding source, ELF, and Lean SHA-256 digests together.

## Grammar (v0.1)

```text
program     := "program" IDENT "{" program_item* "}"
program_item:= "sbpf" ("v0" | "v1" | "v2" | "v3") ";"
             | "syscalls" "{" (IDENT ("," IDENT)* ","?)? "}"
             | "pq_safe" ";"
             | account_def
             | instr_def

account_def := "account" IDENT "{" account_item* "}"
account_item:= IDENT ":" scalar_type ("," | ";")?
             | "invariant" expr ("," | ";")?

instr_def   := "instruction" IDENT "(" param_list? ")" "->" "Result" "<" "(" ")" "," "u64" ">"
               ("requires" expr)* ("ensures" expr)* block

param       := ("signer" | "mut")* IDENT ":" param_type
param_type  := "Account" ("<" IDENT ("," "owner" "=" "self")? ">")?
             | scalar_type

scalar_type := "pubkey" | "u64" | "u32" | "u8" | "bool"

stmt        := "let" IDENT (":" scalar_type)? "=" assign_rhs ";"
             | IDENT "." IDENT "=" assign_rhs ";"
             | "if" expr block ("else" block)?
             | "log" "(" STRING ")" ";"
             | "fail" INT ";"?
             | "ok" ";"?

assign_rhs  := checked_op "(" expr "," expr ")" "else" "fail" INT
             | expr

checked_op  := "checked_add" | "checked_sub" | "checked_mul" | "checked_div"
```

## Account Layouts

Fields in an `account` block are laid out sequentially in declaration order:

| Type | Size (bytes) |
| --- | --- |
| `pubkey` | 32 |
| `u64` | 8 |
| `u32` | 4 |
| `u8` | 1 |
| `bool` | 1 |

## Static Security Checks

1. **Mutability enforcement:** Mutating `acct.field` requires `mut` on parameter `acct`.
2. **Owner-check enforcement:** Mutating any field of a typed `Account<T>` requires `owner = self` on that parameter.
3. **Syscall allowlist:**
   - `sol_panic_` and `abort` are unconditionally rejected.
   - All declared syscalls must exist in Solana's sBPF syscall registry.
   - `log("...")` requires `sol_log_` in `syscalls { ... }`.
4. **Post-quantum profile (`pq_safe;`):** When a program declares the `pq_safe;` directive, every syscall in its `syscalls { ... }` block is checked against the elliptic-curve syscall families `sol_secp256*`, `sol_alt_bn128_*`, and `sol_curve_*`. Declaring any of these quantum-vulnerable syscalls is a compile-time error.
5. **Specification discipline:** `old(...)` is permitted only inside `ensures` clauses; invariants, `requires`, `ensures`, and `if` conditions must type-check as `bool`.

## Lean 4 Proof Emission

For each `program`, the compiler emits `namespace <name>` (verified with Lean 4.36+) containing:

- A 32-byte `Pubkey` structure (`w0 w1 w2 w3 : UInt64`) and checked arithmetic helpers (`checked_add`, `checked_sub`, `checked_mul`, `checked_div`) returning `Except UInt64 Nat`.
- A Lean `structure` and `<Account>_invariant` predicate for each `account`.
- A pure functional transition model `def <instr> ... : Except UInt64 <RetType>` for each `instruction`, with early-return short-circuiting for `fail` and checked semantics for both `checked_*` and plain `+ - * /`.
- `theorem <instr>_preserves_invariants` and `theorem <instr>_postconditions` derived directly from every `requires`, `ensures`, and `invariant` clause, discharged without `sorry`.
- For programs declaring `pq_safe;`, `theorem pq_safe`, which proves that the declared syscall allowlist contains no elliptic-curve syscalls (`eccSyscalls = []`).

> **Verification scope:** The emitted Lean 4 theorems verify the abstract instruction specification and account invariants. The emitted sBPF `v3` ELF is independently verified against the Solana entrypoint ABI in LiteSVM; machine-checked bytecode-to-Lean equivalence is not claimed in v0.1.

## Post-Quantum Support

- **`pq_safe;` directive:** Declared once inside the `program` block. It enforces an elliptic-curve-free syscall set at compile time and adds the `pq_safe` theorem to the generated Lean 4 module.
- **Example:** [`examples/pq_vault_v1.rsvm`](../examples/pq_vault_v1.rsvm) declares `pq_safe;`, compiles to a deterministic strict sBPF `v3` ELF, and is reported by `rootsvm elf` with `post_quantum.status: "pq_ready"`.

```sh
rootsvm compile examples/pq_vault_v1.rsvm --out-dir ./build
rootsvm elf ./build/pq_vault_v1.so --format json
```

## sBPF ELF64 Emission & Solana Entrypoint ABI

The compiler emits a deterministic, strict SIMD-0189 / SIMD-0178 little-endian ELF64 shared object accepted by Solana/Agave (`anza-xyz/sbpf` strict parser) and LiteSVM:

- **ELF64 header:** `ET_DYN`, `EM_BPF = 247`, `e_flags` matching `sbpf vX;` (`3` for `v3`), `e_entry = 0x100000000`.
- **Strict `PT_LOAD` segments:** Separate contiguous 8-byte-aligned segments — `PF_R` `.rodata` at vaddr `0x0` (prefixed with 8 zero bytes so string pointers start at `0x8`, omitted when `.rodata` is empty) and `PF_X` `.text` at vaddr `0x100000000`.
- **Solana input buffer ABI:** Parses `u64` account count at `[r1 + 0]`, walks every serialized account entry handling both non-duplicate (`0xFF`, stride `(data_len + 10343) & ~7`) and duplicate (`< 0xFF`, stride `8`) markers including trailing extra accounts, locates `ix_data_len`, `ix_data`, and the 32-byte `program_id` at `ix_data + ix_data_len`, dispatches on the 1-byte discriminator `ix_data[0]`, and unpacks little-endian scalar arguments starting at `ix_data[1..]`.
- **Runtime checks:** Every instruction enforces account count, `ix_data_len`, non-duplicate declared accounts, `signer`, `mut`, full 32-byte `owner = self` against `program_id`, typed account `data_len`, full 32-byte `pubkey` equality/copy, every `requires` precondition, and overflow/underflow/divide-by-zero safety on both `checked_*` and plain `+ - * /`.
- **Syscalls:** Encodes `log("...")` as a static sBPF `call` (`0x85`, `src = 0`) with immediate `murmur3_32("sol_log_", 0)` and `lddw` pointer into `.rodata`.
- **Zero trailing padding:** Exact ELF bounds match total file length, verified automatically via `rootsvm elf`.

### Runtime Error Codes (`InstructionError::Custom(N)`)

| Code | Meaning |
| --- | --- |
| `0` | Success (`ok`) |
| `1..999` | Program-defined `fail N` / `else fail N` error codes |
| `1000` | Unknown instruction discriminator |
| `1001` | Not enough accounts passed to instruction |
| `1002` | Missing required `signer` on account |
| `1003` | Missing required `mut` (writable) flag on account |
| `1004` | Account `owner != program_id` (`owner = self` check failed) |
| `1005` | Account `data_len` smaller than declared `account` schema |
| `1006` | Instruction data shorter than discriminator + scalar arguments |
| `1007` | `requires` precondition evaluated to `false` |
| `1008` | Unsigned 64-bit arithmetic overflow or underflow |
| `1009` | Division by zero |
| `1010` | Duplicate account stub passed in a declared account slot |
