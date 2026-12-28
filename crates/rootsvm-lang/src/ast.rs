//! Abstract syntax tree for the RootSVM language (`.rsvm`).

use crate::error::Span;
use serde::{Deserialize, Serialize};

/// Target sBPF ISA version declared by `sbpf vX;`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SbpfTarget {
    V0,
    V1,
    V2,
    V3,
}

impl SbpfTarget {
    pub const fn flags(self) -> u32 {
        match self {
            SbpfTarget::V0 => 0,
            SbpfTarget::V1 => 1,
            SbpfTarget::V2 => 2,
            SbpfTarget::V3 => 3,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            SbpfTarget::V0 => "v0",
            SbpfTarget::V1 => "v1",
            SbpfTarget::V2 => "v2",
            SbpfTarget::V3 => "v3",
        }
    }

    pub const fn to_audit_version(self) -> rootsvm_audit::SbpfVersion {
        match self {
            SbpfTarget::V0 => rootsvm_audit::SbpfVersion::V0,
            SbpfTarget::V1 => rootsvm_audit::SbpfVersion::V1,
            SbpfTarget::V2 => rootsvm_audit::SbpfVersion::V2,
            SbpfTarget::V3 => rootsvm_audit::SbpfVersion::V3,
        }
    }
}

/// Identifier paired with its source location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpannedIdent {
    pub name: String,
    pub span: Span,
}

/// Primitive scalar types supported in accounts, parameters, and expressions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScalarType {
    Pubkey,
    U64,
    U32,
    U8,
    Bool,
}

impl ScalarType {
    pub const fn byte_size(self) -> usize {
        match self {
            ScalarType::Pubkey => 32,
            ScalarType::U64 => 8,
            ScalarType::U32 => 4,
            ScalarType::U8 => 1,
            ScalarType::Bool => 1,
        }
    }

    pub const fn is_uint(self) -> bool {
        matches!(self, ScalarType::U64 | ScalarType::U32 | ScalarType::U8)
    }

    pub const fn label(self) -> &'static str {
        match self {
            ScalarType::Pubkey => "pubkey",
            ScalarType::U64 => "u64",
            ScalarType::U32 => "u32",
            ScalarType::U8 => "u8",
            ScalarType::Bool => "bool",
        }
    }

    pub const fn lean_type(self) -> &'static str {
        match self {
            ScalarType::Pubkey => "Pubkey",
            ScalarType::U64 | ScalarType::U32 | ScalarType::U8 => "Nat",
            ScalarType::Bool => "Bool",
        }
    }
}

/// Top-level `.rsvm` program definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    pub name: String,
    pub span: Span,
    pub sbpf_version: SbpfTarget,
    pub syscalls: Vec<SpannedIdent>,
    /// `pq_safe;` directive: reject elliptic-curve syscalls and emit the Lean 4 `pq_safe` theorem.
    pub pq_safe: bool,
    pub accounts: Vec<AccountDef>,
    pub instructions: Vec<InstructionDef>,
}

/// On-chain account schema and its state invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountDef {
    pub name: String,
    pub span: Span,
    pub fields: Vec<FieldDef>,
    pub invariants: Vec<SpannedExpr>,
}

/// Field in an account layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldDef {
    pub name: String,
    pub ty: ScalarType,
    pub span: Span,
}

/// Program instruction handler with specification clauses and body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstructionDef {
    pub name: String,
    pub span: Span,
    pub params: Vec<ParamDef>,
    pub requires: Vec<SpannedExpr>,
    pub ensures: Vec<SpannedExpr>,
    pub body: Vec<Stmt>,
}

/// Instruction parameter (account or scalar argument).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParamDef {
    Account(AccountParam),
    Scalar(ScalarParam),
}

impl ParamDef {
    pub fn name(&self) -> &str {
        match self {
            ParamDef::Account(a) => &a.name,
            ParamDef::Scalar(s) => &s.name,
        }
    }

    pub fn span(&self) -> Span {
        match self {
            ParamDef::Account(a) => a.span,
            ParamDef::Scalar(s) => s.span,
        }
    }
}

/// Account parameter with Solana runtime constraints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountParam {
    pub name: String,
    pub span: Span,
    pub is_signer: bool,
    pub is_mut: bool,
    pub account_type: Option<String>,
    pub owner_self: bool,
}

/// Scalar instruction argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScalarParam {
    pub name: String,
    pub span: Span,
    pub ty: ScalarType,
}

/// Checked arithmetic intrinsic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckedOp {
    Add,
    Sub,
    Mul,
    Div,
}

impl CheckedOp {
    pub const fn name(self) -> &'static str {
        match self {
            CheckedOp::Add => "checked_add",
            CheckedOp::Sub => "checked_sub",
            CheckedOp::Mul => "checked_mul",
            CheckedOp::Div => "checked_div",
        }
    }
}

/// Binary operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Add,
    Sub,
    Mul,
    Div,
}

/// Expression paired with its source location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpannedExpr {
    pub expr: Expr,
    pub span: Span,
}

/// Expression node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    IntLit(u64),
    BoolLit(bool),
    Ident(String),
    FieldAccess {
        target: String,
        field: String,
    },
    Old(Box<SpannedExpr>),
    Binary {
        op: BinOp,
        left: Box<SpannedExpr>,
        right: Box<SpannedExpr>,
    },
    CheckedCall {
        op: CheckedOp,
        left: Box<SpannedExpr>,
        right: Box<SpannedExpr>,
    },
}

/// Right-hand side of an assignment or `let` binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssignRhs {
    Expr(SpannedExpr),
    CheckedOrFail {
        op: CheckedOp,
        left: SpannedExpr,
        right: SpannedExpr,
        fail_code: u64,
    },
}

/// Statement inside an instruction body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stmt {
    Assign {
        target: String,
        field: String,
        value: AssignRhs,
        span: Span,
    },
    Let {
        name: String,
        ty: Option<ScalarType>,
        value: AssignRhs,
        span: Span,
    },
    If {
        cond: SpannedExpr,
        then_branch: Vec<Stmt>,
        else_branch: Vec<Stmt>,
        span: Span,
    },
    Log {
        message: String,
        span: Span,
    },
    Fail {
        code: u64,
        span: Span,
    },
    Ok {
        span: Span,
    },
}
