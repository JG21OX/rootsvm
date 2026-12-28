//! Static semantic, type, account-safety, and syscall allowlist checker.

use crate::ast::{
    AccountDef, AccountParam, AssignRhs, BinOp, Expr, InstructionDef, ParamDef, Program,
    ScalarType, SpannedExpr, Stmt,
};
use crate::error::{LangError, Span};
use rootsvm_audit::post_quantum::{is_ecc_syscall, ECC_PRECOMPILES, ZK_ELGAMAL_PROOF_PROGRAM};
use rootsvm_audit::syscalls::{lookup_syscall_by_name, SyscallCategory};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Byte layout of a single account field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldLayout {
    pub name: String,
    pub ty: ScalarType,
    pub offset: usize,
    pub size: usize,
}

/// Deterministic byte layout of an `account` definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountLayout {
    pub name: String,
    pub fields: Vec<FieldLayout>,
    pub total_size: usize,
}

/// Type-checked and security-verified RootSVM program ready for code generation.
#[derive(Debug, Clone)]
pub struct CheckedProgram {
    pub program: Program,
    pub layouts: BTreeMap<String, AccountLayout>,
    pub declared_syscalls: Vec<String>,
    pub used_syscalls: Vec<String>,
}

/// Runs all static semantic, type, account-safety, and syscall checks on a parsed `Program`.
pub fn check_program(program: Program) -> Result<CheckedProgram, LangError> {
    let declared_syscalls = check_syscalls(&program)?;
    let declared_set: BTreeSet<String> = declared_syscalls.iter().cloned().collect();

    // Post-quantum profile: reject quantum-vulnerable elliptic-curve syscalls
    // and embedded ECC precompile / ZK ElGamal Proof program IDs.
    if program.pq_safe {
        for sc in &program.syscalls {
            if is_ecc_syscall(&sc.name) {
                return Err(LangError::Check {
                    span: sc.span,
                    message: format!(
                        "pq_safe program '{}' declares elliptic-curve syscall '{}', which is quantum-vulnerable; remove it or drop the pq_safe directive",
                        program.name, sc.name
                    ),
                });
            }
        }
        for instr in &program.instructions {
            check_pq_safe_stmts(&program.name, &instr.body)?;
        }
    }

    // 1. Validate accounts and compute deterministic byte layouts.
    let mut accounts_by_name: BTreeMap<String, &AccountDef> = BTreeMap::new();
    let mut layouts: BTreeMap<String, AccountLayout> = BTreeMap::new();

    for acct in &program.accounts {
        if accounts_by_name.contains_key(&acct.name) {
            return Err(LangError::Check {
                span: acct.span,
                message: format!("duplicate account definition '{}'", acct.name),
            });
        }
        let mut seen_fields: BTreeMap<String, ScalarType> = BTreeMap::new();
        let mut field_layouts = Vec::with_capacity(acct.fields.len());
        let mut offset = 0usize;

        for field in &acct.fields {
            if seen_fields.contains_key(&field.name) {
                return Err(LangError::Check {
                    span: field.span,
                    message: format!(
                        "duplicate field '{}' in account '{}'",
                        field.name, acct.name
                    ),
                });
            }
            let size = field.ty.byte_size();
            seen_fields.insert(field.name.clone(), field.ty);
            field_layouts.push(FieldLayout {
                name: field.name.clone(),
                ty: field.ty,
                offset,
                size,
            });
            offset += size;
        }

        // Check account invariants in field scope (old() forbidden).
        for inv in &acct.invariants {
            let env = ExprEnv {
                account_fields: Some(&seen_fields),
                params: None,
                locals: None,
                accounts: &accounts_by_name,
                allow_old: false,
            };
            let ty = check_expr(inv, &env)?;
            if ty != ScalarType::Bool {
                return Err(LangError::Check {
                    span: inv.span,
                    message: format!(
                        "account invariant must have type bool, found {}",
                        ty.label()
                    ),
                });
            }
        }

        accounts_by_name.insert(acct.name.clone(), acct);
        layouts.insert(
            acct.name.clone(),
            AccountLayout {
                name: acct.name.clone(),
                fields: field_layouts,
                total_size: offset,
            },
        );
    }

    // 2. Validate instructions.
    let mut seen_instructions: BTreeSet<String> = BTreeSet::new();
    let mut used_syscalls_set: BTreeSet<String> = BTreeSet::new();

    for instr in &program.instructions {
        if !seen_instructions.insert(instr.name.clone()) {
            return Err(LangError::Check {
                span: instr.span,
                message: format!("duplicate instruction '{}'", instr.name),
            });
        }
        check_instruction(
            instr,
            &accounts_by_name,
            &declared_set,
            &mut used_syscalls_set,
        )?;
    }

    let used_syscalls: Vec<String> = used_syscalls_set.into_iter().collect();

    Ok(CheckedProgram {
        program,
        layouts,
        declared_syscalls,
        used_syscalls,
    })
}

fn check_syscalls(program: &Program) -> Result<Vec<String>, LangError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(program.syscalls.len());

    for sc in &program.syscalls {
        if !seen.insert(sc.name.clone()) {
            return Err(LangError::Check {
                span: sc.span,
                message: format!("duplicate syscall '{}' in syscalls block", sc.name),
            });
        }
        match lookup_syscall_by_name(&sc.name) {
            Some(SyscallCategory::Panic) => {
                return Err(LangError::Check {
                    span: sc.span,
                    message: format!(
                        "forbidden panic/abort syscall '{}' is not allowed in RootSVM programs",
                        sc.name
                    ),
                });
            }
            Some(_) => out.push(sc.name.clone()),
            None => {
                return Err(LangError::Check {
                    span: sc.span,
                    message: format!(
                        "unknown syscall '{}' is not in the Solana sBPF syscall registry",
                        sc.name
                    ),
                });
            }
        }
    }

    Ok(out)
}

enum ParamBinding<'a> {
    Account(&'a AccountParam),
    Scalar(ScalarType),
}

struct ExprEnv<'a> {
    account_fields: Option<&'a BTreeMap<String, ScalarType>>,
    params: Option<&'a BTreeMap<String, ParamBinding<'a>>>,
    locals: Option<&'a BTreeMap<String, ScalarType>>,
    accounts: &'a BTreeMap<String, &'a AccountDef>,
    allow_old: bool,
}

fn check_instruction(
    instr: &InstructionDef,
    accounts: &BTreeMap<String, &AccountDef>,
    declared_syscalls: &BTreeSet<String>,
    used_syscalls: &mut BTreeSet<String>,
) -> Result<(), LangError> {
    let mut params: BTreeMap<String, ParamBinding<'_>> = BTreeMap::new();

    for p in &instr.params {
        if params.contains_key(p.name()) {
            return Err(LangError::Check {
                span: p.span(),
                message: format!(
                    "duplicate parameter '{}' in instruction '{}'",
                    p.name(),
                    instr.name
                ),
            });
        }
        match p {
            ParamDef::Account(a) => {
                if let Some(ref acct_ty) = a.account_type {
                    if !accounts.contains_key(acct_ty) {
                        return Err(LangError::Check {
                            span: a.span,
                            message: format!("unknown account type '{acct_ty}'"),
                        });
                    }
                }
                params.insert(a.name.clone(), ParamBinding::Account(a));
            }
            ParamDef::Scalar(s) => {
                params.insert(s.name.clone(), ParamBinding::Scalar(s.ty));
            }
        }
    }

    // Check requires (old() forbidden)
    let req_env = ExprEnv {
        account_fields: None,
        params: Some(&params),
        locals: None,
        accounts,
        allow_old: false,
    };
    for req in &instr.requires {
        let ty = check_expr(req, &req_env)?;
        if ty != ScalarType::Bool {
            return Err(LangError::Check {
                span: req.span,
                message: format!("requires clause must have type bool, found {}", ty.label()),
            });
        }
    }

    // Check ensures (old() allowed)
    let ens_env = ExprEnv {
        account_fields: None,
        params: Some(&params),
        locals: None,
        accounts,
        allow_old: true,
    };
    for ens in &instr.ensures {
        let ty = check_expr(ens, &ens_env)?;
        if ty != ScalarType::Bool {
            return Err(LangError::Check {
                span: ens.span,
                message: format!("ensures clause must have type bool, found {}", ty.label()),
            });
        }
    }

    // Check statements
    let mut locals: BTreeMap<String, ScalarType> = BTreeMap::new();
    check_stmts(
        &instr.body,
        &params,
        &mut locals,
        accounts,
        declared_syscalls,
        used_syscalls,
    )?;

    Ok(())
}

fn check_stmts(
    stmts: &[Stmt],
    params: &BTreeMap<String, ParamBinding<'_>>,
    locals: &mut BTreeMap<String, ScalarType>,
    accounts: &BTreeMap<String, &AccountDef>,
    declared_syscalls: &BTreeSet<String>,
    used_syscalls: &mut BTreeSet<String>,
) -> Result<(), LangError> {
    for stmt in stmts {
        match stmt {
            Stmt::Assign {
                target,
                field,
                value,
                span,
            } => {
                let acct_param = match params.get(target) {
                    Some(ParamBinding::Account(a)) => *a,
                    Some(ParamBinding::Scalar(_)) => {
                        return Err(LangError::Check {
                            span: *span,
                            message: format!("cannot assign field on scalar parameter '{target}'"),
                        });
                    }
                    None => {
                        return Err(LangError::Check {
                            span: *span,
                            message: format!("unknown account '{target}' in assignment"),
                        });
                    }
                };

                if !acct_param.is_mut {
                    return Err(LangError::Check {
                        span: *span,
                        message: format!(
                            "cannot mutate account '{target}': parameter must be marked 'mut'"
                        ),
                    });
                }

                let acct_type_name =
                    acct_param
                        .account_type
                        .as_deref()
                        .ok_or_else(|| LangError::Check {
                            span: *span,
                            message: format!(
                                "cannot assign field '{field}' on untyped Account '{target}'"
                            ),
                        })?;

                if !acct_param.owner_self {
                    return Err(LangError::Check {
                        span: *span,
                        message: format!(
                            "cannot mutate typed account '{target}': parameter must declare 'owner = self'"
                        ),
                    });
                }

                let acct_def = accounts
                    .get(acct_type_name)
                    .ok_or_else(|| LangError::Check {
                        span: *span,
                        message: format!("unknown account type '{acct_type_name}'"),
                    })?;

                let field_ty = acct_def
                    .fields
                    .iter()
                    .find(|f| f.name == *field)
                    .map(|f| f.ty)
                    .ok_or_else(|| LangError::Check {
                        span: *span,
                        message: format!("account '{acct_type_name}' has no field '{field}'"),
                    })?;

                let env = ExprEnv {
                    account_fields: None,
                    params: Some(params),
                    locals: Some(locals),
                    accounts,
                    allow_old: false,
                };
                let rhs_ty = check_assign_rhs(value, *span, &env)?;
                if rhs_ty != field_ty {
                    return Err(LangError::Check {
                        span: *span,
                        message: format!(
                            "type mismatch assigning '{target}.{field}': expected {}, found {}",
                            field_ty.label(),
                            rhs_ty.label()
                        ),
                    });
                }
            }
            Stmt::Let {
                name,
                ty,
                value,
                span,
            } => {
                if params.contains_key(name) || locals.contains_key(name) {
                    return Err(LangError::Check {
                        span: *span,
                        message: format!("variable '{name}' is already defined in this scope"),
                    });
                }
                let env = ExprEnv {
                    account_fields: None,
                    params: Some(params),
                    locals: Some(locals),
                    accounts,
                    allow_old: false,
                };
                let rhs_ty = check_assign_rhs(value, *span, &env)?;
                if let Some(expected) = ty {
                    if *expected != rhs_ty {
                        return Err(LangError::Check {
                            span: *span,
                            message: format!(
                                "type mismatch in let '{name}': expected {}, found {}",
                                expected.label(),
                                rhs_ty.label()
                            ),
                        });
                    }
                }
                locals.insert(name.clone(), rhs_ty);
            }
            Stmt::If {
                cond,
                then_branch,
                else_branch,
                span: _,
            } => {
                let env = ExprEnv {
                    account_fields: None,
                    params: Some(params),
                    locals: Some(locals),
                    accounts,
                    allow_old: false,
                };
                let cond_ty = check_expr(cond, &env)?;
                if cond_ty != ScalarType::Bool {
                    return Err(LangError::Check {
                        span: cond.span,
                        message: format!(
                            "if condition must have type bool, found {}",
                            cond_ty.label()
                        ),
                    });
                }
                let mut then_locals = locals.clone();
                check_stmts(
                    then_branch,
                    params,
                    &mut then_locals,
                    accounts,
                    declared_syscalls,
                    used_syscalls,
                )?;
                let mut else_locals = locals.clone();
                check_stmts(
                    else_branch,
                    params,
                    &mut else_locals,
                    accounts,
                    declared_syscalls,
                    used_syscalls,
                )?;
            }
            Stmt::Log { message: _, span } => {
                if !declared_syscalls.contains("sol_log_") {
                    return Err(LangError::Check {
                        span: *span,
                        message: "log(...) requires 'sol_log_' to be declared in syscalls { ... }"
                            .into(),
                    });
                }
                used_syscalls.insert("sol_log_".to_string());
            }
            Stmt::Fail { .. } | Stmt::Ok { .. } => {}
        }
    }
    Ok(())
}

fn check_assign_rhs(
    rhs: &AssignRhs,
    span: Span,
    env: &ExprEnv<'_>,
) -> Result<ScalarType, LangError> {
    match rhs {
        AssignRhs::Expr(e) => check_expr(e, env),
        AssignRhs::CheckedOrFail {
            op, left, right, ..
        } => {
            let lt = check_expr(left, env)?;
            let rt = check_expr(right, env)?;
            if !lt.is_uint() || lt != rt {
                return Err(LangError::Check {
                    span,
                    message: format!(
                        "{} requires two matching unsigned integer operands, found {} and {}",
                        op.name(),
                        lt.label(),
                        rt.label()
                    ),
                });
            }
            Ok(lt)
        }
    }
}

fn check_expr(se: &SpannedExpr, env: &ExprEnv<'_>) -> Result<ScalarType, LangError> {
    match &se.expr {
        Expr::IntLit(_) => Ok(ScalarType::U64),
        Expr::BoolLit(_) => Ok(ScalarType::Bool),
        Expr::Ident(name) => {
            if let Some(fields) = env.account_fields {
                if let Some(&ty) = fields.get(name) {
                    return Ok(ty);
                }
            }
            if let Some(locals) = env.locals {
                if let Some(&ty) = locals.get(name) {
                    return Ok(ty);
                }
            }
            if let Some(params) = env.params {
                match params.get(name) {
                    Some(ParamBinding::Scalar(ty)) => return Ok(*ty),
                    Some(ParamBinding::Account(_)) => {
                        return Err(LangError::Check {
                            span: se.span,
                            message: format!(
                                "account '{name}' cannot be used as a scalar value; access a field such as '{name}.key'"
                            ),
                        });
                    }
                    None => {}
                }
            }
            Err(LangError::Check {
                span: se.span,
                message: format!("unknown identifier '{name}'"),
            })
        }
        Expr::FieldAccess { target, field } => {
            let params = env.params.ok_or_else(|| LangError::Check {
                span: se.span,
                message: format!("cannot access '{target}.{field}' in this context"),
            })?;
            let acct_param = match params.get(target) {
                Some(ParamBinding::Account(a)) => *a,
                Some(ParamBinding::Scalar(_)) => {
                    return Err(LangError::Check {
                        span: se.span,
                        message: format!("scalar parameter '{target}' has no field '{field}'"),
                    });
                }
                None => {
                    return Err(LangError::Check {
                        span: se.span,
                        message: format!("unknown account '{target}'"),
                    });
                }
            };
            if field == "key" {
                return Ok(ScalarType::Pubkey);
            }
            let acct_type = acct_param
                .account_type
                .as_deref()
                .ok_or_else(|| LangError::Check {
                    span: se.span,
                    message: format!(
                        "untyped Account '{target}' only exposes '.key', not '.{field}'"
                    ),
                })?;
            let acct_def = env
                .accounts
                .get(acct_type)
                .ok_or_else(|| LangError::Check {
                    span: se.span,
                    message: format!("unknown account type '{acct_type}'"),
                })?;
            acct_def
                .fields
                .iter()
                .find(|f| f.name == *field)
                .map(|f| f.ty)
                .ok_or_else(|| LangError::Check {
                    span: se.span,
                    message: format!("account '{acct_type}' has no field '{field}'"),
                })
        }
        Expr::Old(inner) => {
            if !env.allow_old {
                return Err(LangError::Check {
                    span: se.span,
                    message: "'old(...)' is only allowed inside 'ensures' clauses".into(),
                });
            }
            check_expr(inner, env)
        }
        Expr::CheckedCall { op, left, right } => {
            let lt = check_expr(left, env)?;
            let rt = check_expr(right, env)?;
            if !lt.is_uint() || lt != rt {
                return Err(LangError::Check {
                    span: se.span,
                    message: format!(
                        "{} requires two matching unsigned integer operands, found {} and {}",
                        op.name(),
                        lt.label(),
                        rt.label()
                    ),
                });
            }
            Ok(lt)
        }
        Expr::Binary { op, left, right } => {
            let lt = check_expr(left, env)?;
            let rt = check_expr(right, env)?;
            match op {
                BinOp::Eq | BinOp::Ne => {
                    if lt != rt {
                        return Err(LangError::Check {
                            span: se.span,
                            message: format!(
                                "cannot compare {} and {} for equality",
                                lt.label(),
                                rt.label()
                            ),
                        });
                    }
                    Ok(ScalarType::Bool)
                }
                BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                    if !lt.is_uint() || lt != rt {
                        return Err(LangError::Check {
                            span: se.span,
                            message: format!(
                                "ordered comparison requires matching unsigned integer operands, found {} and {}",
                                lt.label(),
                                rt.label()
                            ),
                        });
                    }
                    Ok(ScalarType::Bool)
                }
                BinOp::And | BinOp::Or => {
                    if lt != ScalarType::Bool || rt != ScalarType::Bool {
                        return Err(LangError::Check {
                            span: se.span,
                            message: format!(
                                "logical operator requires bool operands, found {} and {}",
                                lt.label(),
                                rt.label()
                            ),
                        });
                    }
                    Ok(ScalarType::Bool)
                }
                BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div => {
                    if !lt.is_uint() || lt != rt {
                        return Err(LangError::Check {
                            span: se.span,
                            message: format!(
                                "arithmetic operator requires matching unsigned integer operands, found {} and {}",
                                lt.label(),
                                rt.label()
                            ),
                        });
                    }
                    Ok(lt)
                }
            }
        }
    }
}

fn check_pq_safe_stmts(program_name: &str, stmts: &[Stmt]) -> Result<(), LangError> {
    for stmt in stmts {
        match stmt {
            Stmt::Log { message, span } => {
                for (name, addr) in ECC_PRECOMPILES {
                    if message.contains(addr) {
                        return Err(LangError::Check {
                            span: *span,
                            message: format!(
                                "pq_safe program '{program_name}' embeds ECC precompile program ID {name} ({addr}); remove it or drop the pq_safe directive"
                            ),
                        });
                    }
                }
                if message.contains(ZK_ELGAMAL_PROOF_PROGRAM) {
                    return Err(LangError::Check {
                        span: *span,
                        message: format!(
                            "pq_safe program '{program_name}' embeds ZK ElGamal Proof program ID ({ZK_ELGAMAL_PROOF_PROGRAM}); remove it or drop the pq_safe directive"
                        ),
                    });
                }
            }
            Stmt::If {
                then_branch,
                else_branch,
                ..
            } => {
                check_pq_safe_stmts(program_name, then_branch)?;
                check_pq_safe_stmts(program_name, else_branch)?;
            }
            _ => {}
        }
    }
    Ok(())
}
