//! Direct deterministic sBPF v3 ELF64 shared object (`.so`) emitter.
//!
//! Emits strict SIMD-0189 / SIMD-0178 ELF64 binaries targeting Solana sBPF v3
//! with zero panic or abort syscalls, real Solana entrypoint input ABI parsing,
//! full runtime account/owner/signer/writable/data_len/requires checks, and
//! 32-byte pubkey comparison and copy.

use crate::ast::{
    AccountParam, AssignRhs, BinOp, CheckedOp, Expr, InstructionDef, ParamDef, ScalarType,
    SpannedExpr, Stmt,
};
use crate::checker::{AccountLayout, CheckedProgram, FieldLayout};
use crate::error::LangError;
use rootsvm_audit::syscalls::hash_symbol_name;
use std::collections::BTreeMap;

// ELF64 constants (strict SIMD-0189 sBPF v3)
const ELF_MAGIC: [u8; 4] = *b"\x7fELF";
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EV_CURRENT: u8 = 1;
const ET_DYN: u16 = 3;
const EM_BPF: u16 = 247;

const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_R: u32 = 4;

const SHT_PROGBITS: u32 = 1;
const SHT_STRTAB: u32 = 3;

const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;

const MM_RODATA_START: u64 = 0x0;
const MM_BYTECODE_START: u64 = 0x1_0000_0000;
/// 8 leading zero bytes in .rodata so no string pointer is ever NULL (0x0).
const RODATA_BASE_VADDR: u64 = 8;

// Solana serialized input buffer constants (Agave / LiteSVM ABI)
const NON_DUP_MARKER: i32 = 0xff;
const ACC_IS_SIGNER_OFF: i16 = 1;
const ACC_IS_WRITABLE_OFF: i16 = 2;
const ACC_KEY_OFF: i16 = 8;
const ACC_OWNER_OFF: i16 = 40;
const ACC_DATA_LEN_OFF: i16 = 80;
const ACC_DATA_OFF: i16 = 88;
/// 88 (header) + 10240 (MAX_PERMITTED_DATA_INCREASE) + 7 (align8) + 8 (rent_epoch) = 10343.
const ACC_STRIDE_ROUND_ADD: i32 = 10_343;

// Non-colliding custom runtime error codes (user `fail N` uses 1..999)
pub const ERR_UNKNOWN_INSTRUCTION: u64 = 1000;
pub const ERR_NOT_ENOUGH_ACCOUNTS: u64 = 1001;
pub const ERR_MISSING_SIGNER: u64 = 1002;
pub const ERR_ACCOUNT_NOT_WRITABLE: u64 = 1003;
pub const ERR_INVALID_ACCOUNT_OWNER: u64 = 1004;
pub const ERR_ACCOUNT_DATA_TOO_SMALL: u64 = 1005;
pub const ERR_IX_DATA_TOO_SHORT: u64 = 1006;
pub const ERR_PRECONDITION_FAILED: u64 = 1007;
pub const ERR_ARITHMETIC_OVERFLOW: u64 = 1008;
pub const ERR_DIVISION_BY_ZERO: u64 = 1009;
pub const ERR_DUPLICATE_ACCOUNT: u64 = 1010;

// Fixed stack frame slots (negative offsets from r10)
const SLOT_NUM_ACCOUNTS: i16 = -8;
const SLOT_IX_LEN: i16 = -16;
const SLOT_IX_DATA_PTR: i16 = -24;
const SLOT_PROG_ID_PTR: i16 = -32;
const SLOT_FIRST_ACCT: i16 = -40;
const MAX_STACK_FRAME: i16 = -4096;

// sBPF v3 opcodes
const OP_LDDW: u8 = 0x18;
const OP_LDXW: u8 = 0x61;
const OP_STXW: u8 = 0x63;
const OP_LDXB: u8 = 0x71;
const OP_STXB: u8 = 0x73;
const OP_LDXDW: u8 = 0x79;
const OP_STXDW: u8 = 0x7b;

const OP_ADD64_IMM: u8 = 0x07;
const OP_ADD64_REG: u8 = 0x0f;
const OP_SUB64_REG: u8 = 0x1f;
const OP_MUL64_REG: u8 = 0x2f;
const OP_DIV64_REG: u8 = 0x3f;
const OP_AND64_IMM: u8 = 0x57;
const OP_MOV64_IMM: u8 = 0xb7;
const OP_MOV64_REG: u8 = 0xbf;

const OP_JA: u8 = 0x05;
const OP_JEQ_IMM: u8 = 0x15;
const OP_JEQ_REG: u8 = 0x1d;
const OP_JGT_REG: u8 = 0x2d;
const OP_JGE_IMM: u8 = 0x35;
const OP_JGE_REG: u8 = 0x3d;
const OP_JNE_IMM: u8 = 0x55;
const OP_JNE_REG: u8 = 0x5d;
const OP_JLT_REG: u8 = 0xad;
const OP_JLE_REG: u8 = 0xbd;

const OP_CALL: u8 = 0x85;
const OP_EXIT: u8 = 0x95;

// Header geometry
const EHDR_SIZE: usize = 64;
const PHDR_SIZE: usize = 56;
const SHDR_SIZE: usize = 64;

fn emit_err(message: String) -> LangError {
    LangError::Emit { message }
}

fn slot_acct_ptr(idx: usize) -> i16 {
    SLOT_FIRST_ACCT - (idx as i16) * 8
}

/// Emits a deterministic strict sBPF v3 ELF64 binary for the checked program.
pub fn emit_sbpf_elf(checked: &CheckedProgram) -> Result<Vec<u8>, LangError> {
    let mut asm = SbpfAssembler::new();
    let prog = &checked.program;

    let max_accounts = prog
        .instructions
        .iter()
        .map(|ix| {
            ix.params
                .iter()
                .filter(|p| matches!(p, ParamDef::Account(_)))
                .count()
        })
        .max()
        .unwrap_or(0);

    // Entrypoint: parse real Solana serialized input buffer at r1.
    // r9 = input buffer ptr
    asm.mov64_reg(9, 1);
    // r6 = num_accounts = [r9 + 0]
    asm.ldxdw(6, 9, 0);
    asm.stxdw(10, SLOT_NUM_ACCOUNTS, 6);

    // Walk all num_accounts entries with cursor r7 = r9 + 8 and index r8 = 0.
    asm.mov64_reg(7, 9);
    asm.add64_imm(7, 8);
    asm.mov64_imm(8, 0);

    let lbl_acct_loop = asm.new_label();
    let lbl_after_accounts = asm.new_label();
    asm.bind(lbl_acct_loop);
    asm.jge_reg(8, 6, lbl_after_accounts);

    // r2 = dup_marker = [r7 + 0]
    asm.ldxb(2, 7, 0);

    let lbl_advance = asm.new_label();
    if max_accounts > 0 {
        asm.jge_imm(8, max_accounts as i32, lbl_advance);
        for k in 0..max_accounts {
            let lbl_next_k = asm.new_label();
            asm.jne_imm(8, k as i32, lbl_next_k);
            let lbl_store_dup = asm.new_label();
            asm.jne_imm(2, NON_DUP_MARKER, lbl_store_dup);
            asm.stxdw(10, slot_acct_ptr(k), 7);
            asm.ja(lbl_advance);
            asm.bind(lbl_store_dup);
            asm.mov64_imm(3, 0);
            asm.stxdw(10, slot_acct_ptr(k), 3);
            asm.ja(lbl_advance);
            asm.bind(lbl_next_k);
        }
    }

    asm.bind(lbl_advance);
    let lbl_is_dup = asm.new_label();
    let lbl_next_iter = asm.new_label();
    asm.jne_imm(2, NON_DUP_MARKER, lbl_is_dup);
    // Non-duplicate stride: ((data_len + 10343) & ~7)
    asm.ldxdw(3, 7, ACC_DATA_LEN_OFF);
    asm.add64_imm(3, ACC_STRIDE_ROUND_ADD);
    asm.and64_imm(3, -8);
    asm.add64_reg(7, 3);
    asm.ja(lbl_next_iter);

    asm.bind(lbl_is_dup);
    asm.add64_imm(7, 8);

    asm.bind(lbl_next_iter);
    asm.add64_imm(8, 1);
    asm.ja(lbl_acct_loop);

    // After all accounts: r7 points to u64 ix_data_len.
    asm.bind(lbl_after_accounts);
    asm.ldxdw(2, 7, 0);
    asm.stxdw(10, SLOT_IX_LEN, 2);

    let lbl_ix_ok = asm.new_label();
    asm.jge_imm(2, 1, lbl_ix_ok);
    emit_return_err(&mut asm, ERR_IX_DATA_TOO_SHORT);

    asm.bind(lbl_ix_ok);
    // r3 = ix_data_ptr = r7 + 8
    asm.mov64_reg(3, 7);
    asm.add64_imm(3, 8);
    asm.stxdw(10, SLOT_IX_DATA_PTR, 3);

    // r4 = program_id_ptr = ix_data_ptr + ix_data_len
    asm.mov64_reg(4, 3);
    asm.add64_reg(4, 2);
    asm.stxdw(10, SLOT_PROG_ID_PTR, 4);

    // r1 = 1-byte instruction discriminator at ix_data[0]
    asm.ldxb(1, 3, 0);

    let mut instr_labels = Vec::with_capacity(prog.instructions.len());
    for (idx, _) in prog.instructions.iter().enumerate() {
        let lbl = asm.new_label();
        asm.jeq_imm(1, idx as i32, lbl);
        instr_labels.push(lbl);
    }

    emit_return_err(&mut asm, ERR_UNKNOWN_INSTRUCTION);

    let frame_base = SLOT_FIRST_ACCT - (max_accounts as i16) * 8;

    // Emit each instruction handler.
    for (idx, instr) in prog.instructions.iter().enumerate() {
        asm.bind(instr_labels[idx]);
        emit_instruction_body(&mut asm, instr, &checked.layouts, frame_base)?;
    }

    let text_bytes = asm.finish()?;
    let rodata_bytes = asm.rodata;

    build_elf64(prog.sbpf_version.flags(), &text_bytes, &rodata_bytes)
}

struct InstrCtx<'a> {
    layouts: &'a BTreeMap<String, AccountLayout>,
    /// Account name -> (account_index, AccountParam)
    accounts: BTreeMap<String, (usize, &'a AccountParam)>,
    /// Scalar param name -> (byte offset within ix_data, ScalarType)
    scalars: BTreeMap<String, (i16, ScalarType)>,
    /// Local `let` variables -> (stack slot offset from r10, ScalarType)
    locals: BTreeMap<String, (i16, ScalarType)>,
    /// Current lowest allocated stack offset for locals (multiple of 8, negative).
    local_cursor: i16,
    /// Current lowest allocated stack offset for expression temporaries.
    temp_cursor: i16,
}

impl<'a> InstrCtx<'a> {
    fn alloc_local(&mut self, name: String, ty: ScalarType) -> Result<i16, LangError> {
        let size = if ty == ScalarType::Pubkey { 32i16 } else { 8i16 };
        let next = self.local_cursor.checked_sub(size).ok_or_else(|| {
            emit_err("stack frame overflow allocating local variable".into())
        })?;
        if next < MAX_STACK_FRAME {
            return Err(emit_err(
                "stack frame exceeds 4096-byte sBPF limit".into(),
            ));
        }
        self.local_cursor = next;
        self.temp_cursor = self.temp_cursor.min(self.local_cursor);
        self.locals.insert(name, (next, ty));
        Ok(next)
    }

    fn push_temp(&mut self, bytes: i16) -> Result<i16, LangError> {
        let next = self.temp_cursor.checked_sub(bytes).ok_or_else(|| {
            emit_err("stack frame overflow allocating expression temporary".into())
        })?;
        if next < MAX_STACK_FRAME {
            return Err(emit_err(
                "stack frame exceeds 4096-byte sBPF limit".into(),
            ));
        }
        self.temp_cursor = next;
        Ok(next)
    }

    fn field_layout(&self, target: &str, field: &str) -> Result<(usize, &'a FieldLayout), LangError> {
        let &(idx, acct) = self.accounts.get(target).ok_or_else(|| {
            emit_err(format!("unknown account '{target}' during codegen"))
        })?;
        let ty_name = acct.account_type.as_deref().ok_or_else(|| {
            emit_err(format!("untyped account '{target}' has no field '{field}'"))
        })?;
        let layout = self.layouts.get(ty_name).ok_or_else(|| {
            emit_err(format!("missing layout for account type '{ty_name}'"))
        })?;
        let fl = layout
            .fields
            .iter()
            .find(|f| f.name == field)
            .ok_or_else(|| {
                emit_err(format!("missing field '{field}' on account '{ty_name}'"))
            })?;
        Ok((idx, fl))
    }

    fn expr_type(&self, se: &SpannedExpr) -> ScalarType {
        match &se.expr {
            Expr::IntLit(_) => ScalarType::U64,
            Expr::BoolLit(_) => ScalarType::Bool,
            Expr::Ident(name) => {
                if let Some(&(_, ty)) = self.locals.get(name) {
                    ty
                } else if let Some(&(_, ty)) = self.scalars.get(name) {
                    ty
                } else {
                    ScalarType::U64
                }
            }
            Expr::FieldAccess { target, field } => {
                if field == "key" {
                    ScalarType::Pubkey
                } else if let Ok((_, fl)) = self.field_layout(target, field) {
                    fl.ty
                } else {
                    ScalarType::U64
                }
            }
            Expr::Old(inner) => self.expr_type(inner),
            Expr::Binary { op, left, .. } => match op {
                BinOp::Eq
                | BinOp::Ne
                | BinOp::Lt
                | BinOp::Le
                | BinOp::Gt
                | BinOp::Ge
                | BinOp::And
                | BinOp::Or => ScalarType::Bool,
                BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div => self.expr_type(left),
            },
            Expr::CheckedCall { left, .. } => self.expr_type(left),
        }
    }
}

fn emit_instruction_body(
    asm: &mut SbpfAssembler,
    instr: &InstructionDef,
    layouts: &BTreeMap<String, AccountLayout>,
    frame_base: i16,
) -> Result<(), LangError> {
    let mut accounts = BTreeMap::new();
    let mut acct_order: Vec<(usize, &AccountParam)> = Vec::new();
    let mut scalars = BTreeMap::new();
    let mut ix_off: usize = 1; // byte 0 is the 1-byte discriminator

    for param in &instr.params {
        match param {
            ParamDef::Account(a) => {
                let idx = acct_order.len();
                acct_order.push((idx, a));
                accounts.insert(a.name.clone(), (idx, a));
            }
            ParamDef::Scalar(s) => {
                let off_i16 = i16::try_from(ix_off).map_err(|_| {
                    emit_err("instruction scalar arguments exceed i16 offset".into())
                })?;
                scalars.insert(s.name.clone(), (off_i16, s.ty));
                ix_off += s.ty.byte_size();
            }
        }
    }

    // 1. Check num_accounts >= expected_accounts.
    if !acct_order.is_empty() {
        asm.ldxdw(1, 10, SLOT_NUM_ACCOUNTS);
        let lbl_ok = asm.new_label();
        asm.jge_imm(1, acct_order.len() as i32, lbl_ok);
        emit_return_err(asm, ERR_NOT_ENOUGH_ACCOUNTS);
        asm.bind(lbl_ok);
    }

    // 2. Check ix_data_len >= 1 + scalar_args_bytes.
    if ix_off > 1 {
        asm.ldxdw(1, 10, SLOT_IX_LEN);
        let lbl_ok = asm.new_label();
        asm.jge_imm(1, ix_off as i32, lbl_ok);
        emit_return_err(asm, ERR_IX_DATA_TOO_SHORT);
        asm.bind(lbl_ok);
    }

    // 3. Per-account runtime checks: non-duplicate, signer, mut, owner = self, data_len.
    for &(idx, acct) in &acct_order {
        // r6 = account base pointer
        asm.ldxdw(6, 10, slot_acct_ptr(idx));
        let lbl_non_dup = asm.new_label();
        asm.jne_imm(6, 0, lbl_non_dup);
        emit_return_err(asm, ERR_DUPLICATE_ACCOUNT);
        asm.bind(lbl_non_dup);

        if acct.is_signer {
            asm.ldxb(1, 6, ACC_IS_SIGNER_OFF);
            let lbl_ok = asm.new_label();
            asm.jne_imm(1, 0, lbl_ok);
            emit_return_err(asm, ERR_MISSING_SIGNER);
            asm.bind(lbl_ok);
        }

        if acct.is_mut {
            asm.ldxb(1, 6, ACC_IS_WRITABLE_OFF);
            let lbl_ok = asm.new_label();
            asm.jne_imm(1, 0, lbl_ok);
            emit_return_err(asm, ERR_ACCOUNT_NOT_WRITABLE);
            asm.bind(lbl_ok);
        }

        if acct.owner_self {
            // Compare 32-byte owner at [r6 + 40] against 32-byte program_id at [SLOT_PROG_ID_PTR].
            asm.mov64_reg(1, 6);
            asm.add64_imm(1, ACC_OWNER_OFF as i32);
            asm.ldxdw(2, 10, SLOT_PROG_ID_PTR);
            let lbl_owner_fail = asm.new_label();
            let lbl_owner_ok = asm.new_label();
            emit_pubkey_cmp_branch_ne(asm, 1, 2, lbl_owner_fail);
            asm.ja(lbl_owner_ok);
            asm.bind(lbl_owner_fail);
            emit_return_err(asm, ERR_INVALID_ACCOUNT_OWNER);
            asm.bind(lbl_owner_ok);
        }

        if let Some(ref ty_name) = acct.account_type {
            if let Some(layout) = layouts.get(ty_name) {
                if layout.total_size > 0 {
                    asm.ldxdw(1, 6, ACC_DATA_LEN_OFF);
                    let lbl_ok = asm.new_label();
                    asm.jge_imm(1, layout.total_size as i32, lbl_ok);
                    emit_return_err(asm, ERR_ACCOUNT_DATA_TOO_SMALL);
                    asm.bind(lbl_ok);
                }
            }
        }
    }

    let mut ctx = InstrCtx {
        layouts,
        accounts,
        scalars,
        locals: BTreeMap::new(),
        local_cursor: frame_base,
        temp_cursor: frame_base,
    };

    // 4. Runtime checks for all `requires` clauses.
    for req in &instr.requires {
        ctx.temp_cursor = ctx.local_cursor;
        emit_expr_scalar(asm, req, 1, &mut ctx)?;
        let lbl_ok = asm.new_label();
        asm.jne_imm(1, 0, lbl_ok);
        emit_return_err(asm, ERR_PRECONDITION_FAILED);
        asm.bind(lbl_ok);
    }

    // 5. Emit instruction body statements.
    emit_stmts(asm, &instr.body, &mut ctx)?;

    // Ensure handler always terminates cleanly with ok if no explicit terminator was reached.
    asm.mov64_imm(0, 0);
    asm.exit();
    Ok(())
}

fn emit_stmts(
    asm: &mut SbpfAssembler,
    stmts: &[Stmt],
    ctx: &mut InstrCtx<'_>,
) -> Result<(), LangError> {
    for stmt in stmts {
        ctx.temp_cursor = ctx.local_cursor;
        match stmt {
            Stmt::Assign {
                target,
                field,
                value,
                ..
            } => {
                let (acct_idx, fl) = ctx.field_layout(target, field)?;
                let data_off = ACC_DATA_OFF
                    .checked_add(fl.offset as i16)
                    .ok_or_else(|| emit_err("account field offset overflow".into()))?;
                if fl.ty == ScalarType::Pubkey {
                    let AssignRhs::Expr(expr) = value else {
                        return Err(emit_err(
                            "checked arithmetic cannot produce a pubkey".into(),
                        ));
                    };
                    emit_pubkey_ptr(asm, expr, 2, ctx)?;
                    asm.ldxdw(1, 10, slot_acct_ptr(acct_idx));
                    asm.add64_imm(1, data_off as i32);
                    emit_pubkey_copy(asm, 1, 2);
                } else {
                    emit_assign_rhs_scalar(asm, value, 3, ctx)?;
                    asm.ldxdw(1, 10, slot_acct_ptr(acct_idx));
                    emit_store_width(asm, fl.ty, 1, data_off, 3);
                }
            }
            Stmt::Let {
                name, ty, value, ..
            } => {
                let resolved_ty = ty.unwrap_or_else(|| match value {
                    AssignRhs::Expr(e) => ctx.expr_type(e),
                    AssignRhs::CheckedOrFail { left, .. } => ctx.expr_type(left),
                });
                let slot = ctx.alloc_local(name.clone(), resolved_ty)?;
                ctx.temp_cursor = ctx.local_cursor;
                if resolved_ty == ScalarType::Pubkey {
                    let AssignRhs::Expr(expr) = value else {
                        return Err(emit_err(
                            "checked arithmetic cannot produce a pubkey".into(),
                        ));
                    };
                    emit_pubkey_ptr(asm, expr, 2, ctx)?;
                    asm.mov64_reg(1, 10);
                    asm.add64_imm(1, slot as i32);
                    emit_pubkey_copy(asm, 1, 2);
                } else {
                    emit_assign_rhs_scalar(asm, value, 3, ctx)?;
                    asm.stxdw(10, slot, 3);
                }
            }
            Stmt::If {
                cond,
                then_branch,
                else_branch,
                ..
            } => {
                let else_lbl = asm.new_label();
                let end_lbl = asm.new_label();
                emit_expr_scalar(asm, cond, 1, ctx)?;
                asm.jeq_imm(1, 0, else_lbl);
                emit_stmts(asm, then_branch, ctx)?;
                asm.ja(end_lbl);
                asm.bind(else_lbl);
                emit_stmts(asm, else_branch, ctx)?;
                asm.bind(end_lbl);
            }
            Stmt::Log { message, .. } => {
                let ro_off = asm.add_rodata(message.as_bytes());
                let va = RODATA_BASE_VADDR + ro_off as u64;
                asm.lddw(1, va);
                emit_load_u64_imm(asm, 2, message.len() as u64);
                asm.call_syscall("sol_log_");
            }
            Stmt::Fail { code, .. } => {
                emit_return_err(asm, *code);
            }
            Stmt::Ok { .. } => {
                asm.mov64_imm(0, 0);
                asm.exit();
            }
        }
    }
    Ok(())
}

fn emit_assign_rhs_scalar(
    asm: &mut SbpfAssembler,
    rhs: &AssignRhs,
    dst: u8,
    ctx: &mut InstrCtx<'_>,
) -> Result<(), LangError> {
    match rhs {
        AssignRhs::Expr(e) => emit_expr_scalar(asm, e, dst, ctx),
        AssignRhs::CheckedOrFail {
            op,
            left,
            right,
            fail_code,
        } => emit_checked_op(asm, *op, left, right, *fail_code, dst, ctx),
    }
}

fn emit_checked_op(
    asm: &mut SbpfAssembler,
    op: CheckedOp,
    left: &SpannedExpr,
    right: &SpannedExpr,
    fail_code: u64,
    dst: u8,
    ctx: &mut InstrCtx<'_>,
) -> Result<(), LangError> {
    let saved_temp = ctx.temp_cursor;
    let t_off = ctx.push_temp(8)?;
    emit_expr_scalar(asm, left, 1, ctx)?;
    asm.stxdw(10, t_off, 1);
    emit_expr_scalar(asm, right, 2, ctx)?;
    asm.ldxdw(1, 10, t_off);
    ctx.temp_cursor = saved_temp;

    let fail_lbl = asm.new_label();
    let done_lbl = asm.new_label();

    match op {
        CheckedOp::Add => {
            asm.mov64_reg(3, 1);
            asm.add64_reg(3, 2);
            // Unsigned overflow iff (a + b) < a.
            asm.jlt_reg(3, 1, fail_lbl);
            asm.mov64_reg(dst, 3);
            asm.ja(done_lbl);
        }
        CheckedOp::Sub => {
            // Unsigned underflow iff a < b.
            asm.jlt_reg(1, 2, fail_lbl);
            asm.sub64_reg(1, 2);
            asm.mov64_reg(dst, 1);
            asm.ja(done_lbl);
        }
        CheckedOp::Mul => {
            // Exact unsigned 64-bit multiplication overflow check:
            // if a == 0 || b == 0 -> 0; else prod = a * b; if prod / a != b -> overflow.
            let zero_lbl = asm.new_label();
            asm.jeq_imm(1, 0, zero_lbl);
            asm.jeq_imm(2, 0, zero_lbl);
            asm.mov64_reg(3, 1);
            asm.mul64_reg(3, 2);
            asm.mov64_reg(4, 3);
            asm.div64_reg(4, 1);
            asm.jne_reg(4, 2, fail_lbl);
            asm.mov64_reg(dst, 3);
            asm.ja(done_lbl);
            asm.bind(zero_lbl);
            asm.mov64_imm(dst, 0);
            asm.ja(done_lbl);
        }
        CheckedOp::Div => {
            asm.jeq_imm(2, 0, fail_lbl);
            asm.div64_reg(1, 2);
            asm.mov64_reg(dst, 1);
            asm.ja(done_lbl);
        }
    }

    asm.bind(fail_lbl);
    emit_return_err(asm, fail_code);
    asm.bind(done_lbl);
    Ok(())
}

/// Evaluates a scalar (u64/u32/u8/bool) expression into register `dst`.
/// Uses stack temporaries so arbitrarily nested expressions never clobber registers.
fn emit_expr_scalar(
    asm: &mut SbpfAssembler,
    se: &SpannedExpr,
    dst: u8,
    ctx: &mut InstrCtx<'_>,
) -> Result<(), LangError> {
    match &se.expr {
        Expr::IntLit(v) => {
            emit_load_u64_imm(asm, dst, *v);
            Ok(())
        }
        Expr::BoolLit(b) => {
            asm.mov64_imm(dst, if *b { 1 } else { 0 });
            Ok(())
        }
        Expr::Ident(name) => {
            if let Some(&(slot, _ty)) = ctx.locals.get(name) {
                asm.ldxdw(dst, 10, slot);
                Ok(())
            } else if let Some(&(off, ty)) = ctx.scalars.get(name) {
                asm.ldxdw(5, 10, SLOT_IX_DATA_PTR);
                emit_load_width(asm, ty, dst, 5, off);
                Ok(())
            } else {
                Err(emit_err(format!(
                    "unknown identifier '{name}' during codegen"
                )))
            }
        }
        Expr::FieldAccess { target, field } => {
            let (acct_idx, fl) = ctx.field_layout(target, field)?;
            let data_off = ACC_DATA_OFF
                .checked_add(fl.offset as i16)
                .ok_or_else(|| emit_err("account field offset overflow".into()))?;
            asm.ldxdw(5, 10, slot_acct_ptr(acct_idx));
            emit_load_width(asm, fl.ty, dst, 5, data_off);
            Ok(())
        }
        Expr::Old(inner) => emit_expr_scalar(asm, inner, dst, ctx),
        Expr::CheckedCall { op, left, right } => {
            let err = if *op == CheckedOp::Div {
                ERR_DIVISION_BY_ZERO
            } else {
                ERR_ARITHMETIC_OVERFLOW
            };
            emit_checked_op(asm, *op, left, right, err, dst, ctx)
        }
        Expr::Binary { op, left, right } => {
            // Short-circuiting logical operators.
            if *op == BinOp::And {
                let false_lbl = asm.new_label();
                let done_lbl = asm.new_label();
                emit_expr_scalar(asm, left, 1, ctx)?;
                asm.jeq_imm(1, 0, false_lbl);
                emit_expr_scalar(asm, right, 1, ctx)?;
                asm.jeq_imm(1, 0, false_lbl);
                asm.mov64_imm(dst, 1);
                asm.ja(done_lbl);
                asm.bind(false_lbl);
                asm.mov64_imm(dst, 0);
                asm.bind(done_lbl);
                return Ok(());
            }
            if *op == BinOp::Or {
                let true_lbl = asm.new_label();
                let done_lbl = asm.new_label();
                emit_expr_scalar(asm, left, 1, ctx)?;
                asm.jne_imm(1, 0, true_lbl);
                emit_expr_scalar(asm, right, 1, ctx)?;
                asm.jne_imm(1, 0, true_lbl);
                asm.mov64_imm(dst, 0);
                asm.ja(done_lbl);
                asm.bind(true_lbl);
                asm.mov64_imm(dst, 1);
                asm.bind(done_lbl);
                return Ok(());
            }

            // Full 32-byte Pubkey equality / inequality.
            if matches!(op, BinOp::Eq | BinOp::Ne) && ctx.expr_type(left) == ScalarType::Pubkey {
                let saved_temp = ctx.temp_cursor;
                let t_off = ctx.push_temp(8)?;
                emit_pubkey_ptr(asm, left, 1, ctx)?;
                asm.stxdw(10, t_off, 1);
                emit_pubkey_ptr(asm, right, 2, ctx)?;
                asm.ldxdw(1, 10, t_off);
                ctx.temp_cursor = saved_temp;

                let ne_lbl = asm.new_label();
                let done_lbl = asm.new_label();
                emit_pubkey_cmp_branch_ne(asm, 1, 2, ne_lbl);
                asm.mov64_imm(dst, if *op == BinOp::Eq { 1 } else { 0 });
                asm.ja(done_lbl);
                asm.bind(ne_lbl);
                asm.mov64_imm(dst, if *op == BinOp::Eq { 0 } else { 1 });
                asm.bind(done_lbl);
                return Ok(());
            }

            // Checked arithmetic for plain +, -, *, / so overflow/div-by-zero never wraps silently.
            match op {
                BinOp::Add => {
                    return emit_checked_op(
                        asm,
                        CheckedOp::Add,
                        left,
                        right,
                        ERR_ARITHMETIC_OVERFLOW,
                        dst,
                        ctx,
                    );
                }
                BinOp::Sub => {
                    return emit_checked_op(
                        asm,
                        CheckedOp::Sub,
                        left,
                        right,
                        ERR_ARITHMETIC_OVERFLOW,
                        dst,
                        ctx,
                    );
                }
                BinOp::Mul => {
                    return emit_checked_op(
                        asm,
                        CheckedOp::Mul,
                        left,
                        right,
                        ERR_ARITHMETIC_OVERFLOW,
                        dst,
                        ctx,
                    );
                }
                BinOp::Div => {
                    return emit_checked_op(
                        asm,
                        CheckedOp::Div,
                        left,
                        right,
                        ERR_DIVISION_BY_ZERO,
                        dst,
                        ctx,
                    );
                }
                _ => {}
            }

            // Scalar comparisons (Eq, Ne, Lt, Le, Gt, Ge).
            let saved_temp = ctx.temp_cursor;
            let t_off = ctx.push_temp(8)?;
            emit_expr_scalar(asm, left, 1, ctx)?;
            asm.stxdw(10, t_off, 1);
            emit_expr_scalar(asm, right, 2, ctx)?;
            asm.ldxdw(1, 10, t_off);
            ctx.temp_cursor = saved_temp;

            let true_lbl = asm.new_label();
            let done_lbl = asm.new_label();
            match op {
                BinOp::Eq => asm.jeq_reg(1, 2, true_lbl),
                BinOp::Ne => asm.jne_reg(1, 2, true_lbl),
                BinOp::Lt => asm.jlt_reg(1, 2, true_lbl),
                BinOp::Le => asm.jle_reg(1, 2, true_lbl),
                BinOp::Gt => asm.jgt_reg(1, 2, true_lbl),
                BinOp::Ge => asm.jge_reg(1, 2, true_lbl),
                _ => unreachable!(),
            }
            asm.mov64_imm(dst, 0);
            asm.ja(done_lbl);
            asm.bind(true_lbl);
            asm.mov64_imm(dst, 1);
            asm.bind(done_lbl);
            Ok(())
        }
    }
}

/// Computes a 64-bit pointer to the 32-byte Pubkey value of `se` into register `dst`.
fn emit_pubkey_ptr(
    asm: &mut SbpfAssembler,
    se: &SpannedExpr,
    dst: u8,
    ctx: &InstrCtx<'_>,
) -> Result<(), LangError> {
    match &se.expr {
        Expr::FieldAccess { target, field } if field == "key" => {
            let &(acct_idx, _) = ctx.accounts.get(target).ok_or_else(|| {
                emit_err(format!("unknown account '{target}' for .key"))
            })?;
            asm.ldxdw(dst, 10, slot_acct_ptr(acct_idx));
            asm.add64_imm(dst, ACC_KEY_OFF as i32);
            Ok(())
        }
        Expr::FieldAccess { target, field } => {
            let (acct_idx, fl) = ctx.field_layout(target, field)?;
            let data_off = ACC_DATA_OFF
                .checked_add(fl.offset as i16)
                .ok_or_else(|| emit_err("pubkey field offset overflow".into()))?;
            asm.ldxdw(dst, 10, slot_acct_ptr(acct_idx));
            asm.add64_imm(dst, data_off as i32);
            Ok(())
        }
        Expr::Ident(name) => {
            if let Some(&(slot, _)) = ctx.locals.get(name) {
                asm.mov64_reg(dst, 10);
                asm.add64_imm(dst, slot as i32);
                Ok(())
            } else if let Some(&(off, _)) = ctx.scalars.get(name) {
                asm.ldxdw(dst, 10, SLOT_IX_DATA_PTR);
                asm.add64_imm(dst, off as i32);
                Ok(())
            } else {
                Err(emit_err(format!(
                    "unknown pubkey identifier '{name}'"
                )))
            }
        }
        Expr::Old(inner) => emit_pubkey_ptr(asm, inner, dst, ctx),
        _ => Err(emit_err(
            "expected a 32-byte pubkey expression".into(),
        )),
    }
}

/// Compares 32 bytes at `p1` and `p2` (4 x u64 words), jumping to `ne_lbl` if any word differs.
/// Clobbers r3 and r4.
fn emit_pubkey_cmp_branch_ne(asm: &mut SbpfAssembler, p1: u8, p2: u8, ne_lbl: usize) {
    for word in 0..4i16 {
        let off = word * 8;
        asm.ldxdw(3, p1, off);
        asm.ldxdw(4, p2, off);
        asm.jne_reg(3, 4, ne_lbl);
    }
}

/// Copies 32 bytes from `src_ptr` to `dst_ptr` using 4 unrolled u64 loads & stores.
/// Clobbers r3.
fn emit_pubkey_copy(asm: &mut SbpfAssembler, dst_ptr: u8, src_ptr: u8) {
    for word in 0..4i16 {
        let off = word * 8;
        asm.ldxdw(3, src_ptr, off);
        asm.stxdw(dst_ptr, off, 3);
    }
}

fn emit_load_width(asm: &mut SbpfAssembler, ty: ScalarType, dst: u8, base: u8, off: i16) {
    match ty {
        ScalarType::U8 | ScalarType::Bool => asm.ldxb(dst, base, off),
        ScalarType::U32 => asm.ldxw(dst, base, off),
        ScalarType::U64 | ScalarType::Pubkey => asm.ldxdw(dst, base, off),
    }
}

fn emit_store_width(asm: &mut SbpfAssembler, ty: ScalarType, base: u8, off: i16, src: u8) {
    match ty {
        ScalarType::U8 | ScalarType::Bool => asm.stxb(base, off, src),
        ScalarType::U32 => asm.stxw(base, off, src),
        ScalarType::U64 | ScalarType::Pubkey => asm.stxdw(base, off, src),
    }
}

fn emit_load_u64_imm(asm: &mut SbpfAssembler, dst: u8, val: u64) {
    if val <= i32::MAX as u64 {
        asm.mov64_imm(dst, val as i32);
    } else {
        asm.lddw(dst, val);
    }
}

fn emit_return_err(asm: &mut SbpfAssembler, code: u64) {
    emit_load_u64_imm(asm, 0, code);
    asm.exit();
}

struct SbpfAssembler {
    insns: Vec<[u8; 8]>,
    labels: Vec<Option<usize>>,
    pending_jumps: Vec<(usize, usize)>, // (insn_idx, label_id)
    rodata: Vec<u8>,
}

impl SbpfAssembler {
    fn new() -> Self {
        Self {
            insns: Vec::new(),
            labels: Vec::new(),
            pending_jumps: Vec::new(),
            rodata: Vec::new(),
        }
    }

    fn new_label(&mut self) -> usize {
        let id = self.labels.len();
        self.labels.push(None);
        id
    }

    fn bind(&mut self, label: usize) {
        self.labels[label] = Some(self.insns.len());
    }

    fn add_rodata(&mut self, data: &[u8]) -> usize {
        let off = self.rodata.len();
        self.rodata.extend_from_slice(data);
        off
    }

    fn emit(&mut self, opcode: u8, dst: u8, src: u8, off: i16, imm: i32) -> usize {
        let idx = self.insns.len();
        let mut bytes = [0u8; 8];
        bytes[0] = opcode;
        bytes[1] = ((src & 0x0f) << 4) | (dst & 0x0f);
        bytes[2..4].copy_from_slice(&off.to_le_bytes());
        bytes[4..8].copy_from_slice(&imm.to_le_bytes());
        self.insns.push(bytes);
        idx
    }

    fn lddw(&mut self, dst: u8, imm: u64) {
        let lo = (imm as u32) as i32;
        let hi = ((imm >> 32) as u32) as i32;
        self.emit(OP_LDDW, dst, 0, 0, lo);
        self.emit(0x00, 0, 0, 0, hi);
    }

    fn ldxb(&mut self, dst: u8, src: u8, off: i16) {
        self.emit(OP_LDXB, dst, src, off, 0);
    }

    fn ldxw(&mut self, dst: u8, src: u8, off: i16) {
        self.emit(OP_LDXW, dst, src, off, 0);
    }

    fn ldxdw(&mut self, dst: u8, src: u8, off: i16) {
        self.emit(OP_LDXDW, dst, src, off, 0);
    }

    fn stxb(&mut self, dst: u8, off: i16, src: u8) {
        self.emit(OP_STXB, dst, src, off, 0);
    }

    fn stxw(&mut self, dst: u8, off: i16, src: u8) {
        self.emit(OP_STXW, dst, src, off, 0);
    }

    fn stxdw(&mut self, dst: u8, off: i16, src: u8) {
        self.emit(OP_STXDW, dst, src, off, 0);
    }

    fn add64_imm(&mut self, dst: u8, imm: i32) {
        self.emit(OP_ADD64_IMM, dst, 0, 0, imm);
    }

    fn add64_reg(&mut self, dst: u8, src: u8) {
        self.emit(OP_ADD64_REG, dst, src, 0, 0);
    }

    fn sub64_reg(&mut self, dst: u8, src: u8) {
        self.emit(OP_SUB64_REG, dst, src, 0, 0);
    }

    fn mul64_reg(&mut self, dst: u8, src: u8) {
        self.emit(OP_MUL64_REG, dst, src, 0, 0);
    }

    fn div64_reg(&mut self, dst: u8, src: u8) {
        self.emit(OP_DIV64_REG, dst, src, 0, 0);
    }

    fn and64_imm(&mut self, dst: u8, imm: i32) {
        self.emit(OP_AND64_IMM, dst, 0, 0, imm);
    }

    fn mov64_imm(&mut self, dst: u8, imm: i32) {
        self.emit(OP_MOV64_IMM, dst, 0, 0, imm);
    }

    fn mov64_reg(&mut self, dst: u8, src: u8) {
        self.emit(OP_MOV64_REG, dst, src, 0, 0);
    }

    fn ja(&mut self, label: usize) {
        let idx = self.emit(OP_JA, 0, 0, 0, 0);
        self.pending_jumps.push((idx, label));
    }

    fn jeq_imm(&mut self, dst: u8, imm: i32, label: usize) {
        let idx = self.emit(OP_JEQ_IMM, dst, 0, 0, imm);
        self.pending_jumps.push((idx, label));
    }

    fn jne_imm(&mut self, dst: u8, imm: i32, label: usize) {
        let idx = self.emit(OP_JNE_IMM, dst, 0, 0, imm);
        self.pending_jumps.push((idx, label));
    }

    fn jge_imm(&mut self, dst: u8, imm: i32, label: usize) {
        let idx = self.emit(OP_JGE_IMM, dst, 0, 0, imm);
        self.pending_jumps.push((idx, label));
    }

    fn jeq_reg(&mut self, dst: u8, src: u8, label: usize) {
        let idx = self.emit(OP_JEQ_REG, dst, src, 0, 0);
        self.pending_jumps.push((idx, label));
    }

    fn jne_reg(&mut self, dst: u8, src: u8, label: usize) {
        let idx = self.emit(OP_JNE_REG, dst, src, 0, 0);
        self.pending_jumps.push((idx, label));
    }

    fn jlt_reg(&mut self, dst: u8, src: u8, label: usize) {
        let idx = self.emit(OP_JLT_REG, dst, src, 0, 0);
        self.pending_jumps.push((idx, label));
    }

    fn jle_reg(&mut self, dst: u8, src: u8, label: usize) {
        let idx = self.emit(OP_JLE_REG, dst, src, 0, 0);
        self.pending_jumps.push((idx, label));
    }

    fn jgt_reg(&mut self, dst: u8, src: u8, label: usize) {
        let idx = self.emit(OP_JGT_REG, dst, src, 0, 0);
        self.pending_jumps.push((idx, label));
    }

    fn jge_reg(&mut self, dst: u8, src: u8, label: usize) {
        let idx = self.emit(OP_JGE_REG, dst, src, 0, 0);
        self.pending_jumps.push((idx, label));
    }

    fn call_syscall(&mut self, name: &str) {
        let hash = hash_symbol_name(name) as i32;
        self.emit(OP_CALL, 0, 0, 0, hash);
    }

    fn exit(&mut self) {
        self.emit(OP_EXIT, 0, 0, 0, 0);
    }

    fn finish(&mut self) -> Result<Vec<u8>, LangError> {
        for &(insn_idx, label) in &self.pending_jumps {
            let target = self.labels[label]
                .ok_or_else(|| emit_err(format!("unbound jump label {label}")))?;
            let rel = (target as isize) - (insn_idx as isize) - 1;
            let rel_i16 = i16::try_from(rel)
                .map_err(|_| emit_err(format!("jump offset {rel} out of i16 range")))?;
            self.insns[insn_idx][2..4].copy_from_slice(&rel_i16.to_le_bytes());
        }

        let mut out = Vec::with_capacity(self.insns.len() * 8);
        for insn in &self.insns {
            out.extend_from_slice(insn);
        }
        Ok(out)
    }
}

fn align_up(n: usize, align: usize) -> usize {
    (n + align - 1) & !(align - 1)
}

/// Builds a strict SIMD-0189 sBPF v3 ELF64 shared object (`.so`):
/// - `e_machine = EM_BPF (247)`, `e_flags = sbpf_flags`, `e_entry = 0x100000000`
/// - Contiguous 8-byte-aligned `PT_LOAD` program headers:
///   - If `.rodata` is non-empty (`e_phnum = 2`):
///     - PHDR[0]: `PF_R` @ `0x0` (prefixed with 8 zero bytes, padded to 8-byte multiple)
///     - PHDR[1]: `PF_X` @ `0x100000000`
///   - If `.rodata` is empty (`e_phnum = 1`):
///     - PHDR[0]: `PF_X` @ `0x100000000`
fn build_elf64(
    sbpf_flags: u32,
    text: &[u8],
    rodata: &[u8],
) -> Result<Vec<u8>, LangError> {
    let has_rodata = !rodata.is_empty();
    let phnum: usize = if has_rodata { 2 } else { 1 };
    let ph_end = EHDR_SIZE + PHDR_SIZE * phnum; // 120 or 176 (both 8-byte aligned)

    let rodata_padded_size = if has_rodata {
        align_up(8 + rodata.len(), 8)
    } else {
        0
    };
    let rodata_offset = ph_end;
    let text_offset = ph_end + rodata_padded_size;
    let text_size = text.len();

    // Build .shstrtab
    let mut shstrtab = Vec::new();
    shstrtab.push(0);
    let sh_rodata_name = if has_rodata {
        let off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".rodata\0");
        off
    } else {
        0
    };
    let sh_text_name = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".text\0");
    let sh_shstrtab_name = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");

    let shstrtab_offset = align_up(text_offset + text_size, 8);
    let shoff = align_up(shstrtab_offset + shstrtab.len(), 8);
    let shnum: u16 = if has_rodata { 4 } else { 3 };
    let shstrndx: u16 = shnum - 1;
    let total_len = shoff + usize::from(shnum) * SHDR_SIZE;

    let mut buf = vec![0u8; total_len];

    // 1. ELF64 Header
    buf[0..4].copy_from_slice(&ELF_MAGIC);
    buf[4] = ELFCLASS64;
    buf[5] = ELFDATA2LSB;
    buf[6] = EV_CURRENT;
    put_u16(&mut buf, 16, ET_DYN);
    put_u16(&mut buf, 18, EM_BPF);
    put_u32(&mut buf, 20, EV_CURRENT as u32);
    put_u64(&mut buf, 24, MM_BYTECODE_START); // e_entry
    put_u64(&mut buf, 32, EHDR_SIZE as u64); // e_phoff
    put_u64(&mut buf, 40, shoff as u64); // e_shoff
    put_u32(&mut buf, 48, sbpf_flags); // e_flags
    put_u16(&mut buf, 52, EHDR_SIZE as u16); // e_ehsize
    put_u16(&mut buf, 54, PHDR_SIZE as u16); // e_phentsize
    put_u16(&mut buf, 56, phnum as u16); // e_phnum
    put_u16(&mut buf, 58, SHDR_SIZE as u16); // e_shentsize
    put_u16(&mut buf, 60, shnum); // e_shnum
    put_u16(&mut buf, 62, shstrndx); // e_shstrndx

    // 2. Program Headers (strict SIMD-0189 contiguous PT_LOAD)
    let mut ph_off = EHDR_SIZE;
    if has_rodata {
        write_phdr(
            &mut buf,
            ph_off,
            PT_LOAD,
            PF_R,
            rodata_offset as u64,
            MM_RODATA_START,
            rodata_padded_size as u64,
            8,
        );
        ph_off += PHDR_SIZE;
    }
    write_phdr(
        &mut buf,
        ph_off,
        PT_LOAD,
        PF_X,
        text_offset as u64,
        MM_BYTECODE_START,
        text_size as u64,
        8,
    );

    // 3. Payloads: [.rodata], .text, .shstrtab
    if has_rodata {
        // First 8 bytes at rodata_offset remain zero; strings start at rodata_offset + 8 (VA 0x8).
        buf[rodata_offset + 8..rodata_offset + 8 + rodata.len()].copy_from_slice(rodata);
    }
    buf[text_offset..text_offset + text_size].copy_from_slice(text);
    buf[shstrtab_offset..shstrtab_offset + shstrtab.len()].copy_from_slice(&shstrtab);

    // 4. Section Headers
    // [0] NULL (zeroed)
    let mut sh_idx = 1usize;
    if has_rodata {
        write_shdr(
            &mut buf,
            shoff + sh_idx * SHDR_SIZE,
            sh_rodata_name,
            SHT_PROGBITS,
            SHF_ALLOC,
            MM_RODATA_START,
            rodata_offset as u64,
            rodata_padded_size as u64,
            8,
        );
        sh_idx += 1;
    }
    write_shdr(
        &mut buf,
        shoff + sh_idx * SHDR_SIZE,
        sh_text_name,
        SHT_PROGBITS,
        SHF_ALLOC | SHF_EXECINSTR,
        MM_BYTECODE_START,
        text_offset as u64,
        text_size as u64,
        8,
    );
    sh_idx += 1;
    write_shdr(
        &mut buf,
        shoff + sh_idx * SHDR_SIZE,
        sh_shstrtab_name,
        SHT_STRTAB,
        0,
        0,
        shstrtab_offset as u64,
        shstrtab.len() as u64,
        1,
    );

    Ok(buf)
}

#[allow(clippy::too_many_arguments)]
fn write_phdr(
    buf: &mut [u8],
    off: usize,
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_size: u64,
    p_align: u64,
) {
    put_u32(buf, off, p_type);
    put_u32(buf, off + 4, p_flags);
    put_u64(buf, off + 8, p_offset);
    put_u64(buf, off + 16, p_vaddr);
    put_u64(buf, off + 24, p_vaddr); // p_paddr
    put_u64(buf, off + 32, p_size); // p_filesz
    put_u64(buf, off + 40, p_size); // p_memsz
    put_u64(buf, off + 48, p_align);
}

#[allow(clippy::too_many_arguments)]
fn write_shdr(
    buf: &mut [u8],
    off: usize,
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_addralign: u64,
) {
    put_u32(buf, off, sh_name);
    put_u32(buf, off + 4, sh_type);
    put_u64(buf, off + 8, sh_flags);
    put_u64(buf, off + 16, sh_addr);
    put_u64(buf, off + 24, sh_offset);
    put_u64(buf, off + 32, sh_size);
    put_u32(buf, off + 40, 0); // sh_link
    put_u32(buf, off + 44, 0); // sh_info
    put_u64(buf, off + 48, sh_addralign);
    put_u64(buf, off + 56, 0); // sh_entsize
}

fn put_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
