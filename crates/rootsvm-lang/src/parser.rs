//! Recursive-descent parser for the RootSVM language (`.rsvm`).

use crate::ast::{
    AccountDef, AccountParam, AssignRhs, BinOp, CheckedOp, Expr, FieldDef, InstructionDef,
    ParamDef, Program, SbpfTarget, ScalarParam, ScalarType, SpannedExpr, SpannedIdent, Stmt,
};
use crate::error::{LangError, Span};
use crate::lexer::{tokenize, Token, TokenKind};

/// Parses a `.rsvm` source string into a `Program` AST.
pub fn parse_program(src: &str) -> Result<Program, LangError> {
    let tokens = tokenize(src)?;
    let mut parser = Parser { tokens, pos: 0 };
    let program = parser.parse_program()?;
    parser.expect_eof()?;
    Ok(program)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> &Token {
        &self.tokens[self.pos.min(self.tokens.len() - 1)]
    }

    fn peek_kind(&self) -> &TokenKind {
        &self.peek().kind
    }

    fn peek_next_kind(&self) -> &TokenKind {
        let idx = (self.pos + 1).min(self.tokens.len() - 1);
        &self.tokens[idx].kind
    }

    fn span(&self) -> Span {
        self.peek().span
    }

    fn advance(&mut self) -> &Token {
        let idx = self.pos.min(self.tokens.len() - 1);
        if self.pos < self.tokens.len() - 1 {
            self.pos += 1;
        }
        &self.tokens[idx]
    }

    fn expect(&mut self, expected: &TokenKind, label: &str) -> Result<Span, LangError> {
        if self.peek_kind() == expected {
            Ok(self.advance().span)
        } else {
            Err(LangError::Parse {
                span: self.span(),
                message: format!("expected {label}, found {:?}", self.peek_kind()),
            })
        }
    }

    fn expect_eof(&self) -> Result<(), LangError> {
        if matches!(self.peek_kind(), TokenKind::Eof) {
            Ok(())
        } else {
            Err(LangError::Parse {
                span: self.span(),
                message: format!("unexpected trailing token {:?}", self.peek_kind()),
            })
        }
    }

    fn expect_ident(&mut self, label: &str) -> Result<SpannedIdent, LangError> {
        let span = self.span();
        match self.peek_kind().clone() {
            TokenKind::Ident(name) => {
                self.advance();
                Ok(SpannedIdent { name, span })
            }
            other => Err(LangError::Parse {
                span,
                message: format!("expected {label}, found {other:?}"),
            }),
        }
    }

    fn expect_int(&mut self, label: &str) -> Result<u64, LangError> {
        let span = self.span();
        match self.peek_kind() {
            TokenKind::IntLit(v) => {
                let val = *v;
                self.advance();
                Ok(val)
            }
            other => Err(LangError::Parse {
                span,
                message: format!("expected {label}, found {other:?}"),
            }),
        }
    }

    fn parse_program(&mut self) -> Result<Program, LangError> {
        let prog_span = self.expect(&TokenKind::Program, "'program'")?;
        let name = self.expect_ident("program name")?.name;
        self.expect(&TokenKind::LBrace, "'{'")?;

        let mut sbpf_version: Option<SbpfTarget> = None;
        let mut syscalls: Vec<SpannedIdent> = Vec::new();
        let mut syscalls_seen = false;
        let mut pq_safe = false;
        let mut accounts: Vec<AccountDef> = Vec::new();
        let mut instructions: Vec<InstructionDef> = Vec::new();

        while !matches!(self.peek_kind(), TokenKind::RBrace | TokenKind::Eof) {
            match self.peek_kind() {
                TokenKind::Sbpf => {
                    let span = self.advance().span;
                    if sbpf_version.is_some() {
                        return Err(LangError::Parse {
                            span,
                            message: "duplicate 'sbpf' version declaration".into(),
                        });
                    }
                    let ver = self.expect_ident("sBPF version (v0, v1, v2, or v3)")?;
                    let target = match ver.name.as_str() {
                        "v0" => SbpfTarget::V0,
                        "v1" => SbpfTarget::V1,
                        "v2" => SbpfTarget::V2,
                        "v3" => SbpfTarget::V3,
                        other => {
                            return Err(LangError::Parse {
                                span: ver.span,
                                message: format!(
                                    "unsupported sBPF version '{other}' (expected v0, v1, v2, or v3)"
                                ),
                            });
                        }
                    };
                    self.expect(&TokenKind::Semi, "';'")?;
                    sbpf_version = Some(target);
                }
                TokenKind::Syscalls => {
                    let span = self.advance().span;
                    if syscalls_seen {
                        return Err(LangError::Parse {
                            span,
                            message: "duplicate 'syscalls' block".into(),
                        });
                    }
                    syscalls_seen = true;
                    self.expect(&TokenKind::LBrace, "'{'")?;
                    while !matches!(self.peek_kind(), TokenKind::RBrace | TokenKind::Eof) {
                        let sc = self.expect_ident("syscall name")?;
                        syscalls.push(sc);
                        if matches!(self.peek_kind(), TokenKind::Comma) {
                            self.advance();
                        } else if !matches!(self.peek_kind(), TokenKind::RBrace) {
                            return Err(LangError::Parse {
                                span: self.span(),
                                message: "expected ',' or '}' in syscalls block".into(),
                            });
                        }
                    }
                    self.expect(&TokenKind::RBrace, "'}'")?;
                }
                TokenKind::Ident(name) if name == "pq_safe" => {
                    let span = self.advance().span;
                    if pq_safe {
                        return Err(LangError::Parse {
                            span,
                            message: "duplicate 'pq_safe' directive".into(),
                        });
                    }
                    self.expect(&TokenKind::Semi, "';' after 'pq_safe'")?;
                    pq_safe = true;
                }
                TokenKind::Account => {
                    accounts.push(self.parse_account()?);
                }
                TokenKind::Instruction => {
                    instructions.push(self.parse_instruction()?);
                }
                other => {
                    return Err(LangError::Parse {
                        span: self.span(),
                        message: format!(
                            "expected 'sbpf', 'syscalls', 'pq_safe', 'account', or 'instruction', found {other:?}"
                        ),
                    });
                }
            }
        }

        self.expect(&TokenKind::RBrace, "'}'")?;

        Ok(Program {
            name,
            span: prog_span,
            sbpf_version: sbpf_version.unwrap_or(SbpfTarget::V3),
            syscalls,
            pq_safe,
            accounts,
            instructions,
        })
    }

    fn parse_account(&mut self) -> Result<AccountDef, LangError> {
        let span = self.expect(&TokenKind::Account, "'account'")?;
        let name = self.expect_ident("account name")?.name;
        self.expect(&TokenKind::LBrace, "'{'")?;

        let mut fields = Vec::new();
        let mut invariants = Vec::new();

        while !matches!(self.peek_kind(), TokenKind::RBrace | TokenKind::Eof) {
            if matches!(self.peek_kind(), TokenKind::Invariant) {
                self.advance();
                let expr = self.parse_expr()?;
                invariants.push(expr);
                if matches!(self.peek_kind(), TokenKind::Comma | TokenKind::Semi) {
                    self.advance();
                }
            } else {
                let field_ident = self.expect_ident("field name or 'invariant'")?;
                self.expect(&TokenKind::Colon, "':'")?;
                let ty = self.parse_scalar_type()?;
                fields.push(FieldDef {
                    name: field_ident.name,
                    ty,
                    span: field_ident.span,
                });
                if matches!(self.peek_kind(), TokenKind::Comma | TokenKind::Semi) {
                    self.advance();
                }
            }
        }

        self.expect(&TokenKind::RBrace, "'}'")?;
        Ok(AccountDef {
            name,
            span,
            fields,
            invariants,
        })
    }

    fn parse_scalar_type(&mut self) -> Result<ScalarType, LangError> {
        let span = self.span();
        let ty = match self.peek_kind() {
            TokenKind::Pubkey => ScalarType::Pubkey,
            TokenKind::U64 => ScalarType::U64,
            TokenKind::U32 => ScalarType::U32,
            TokenKind::U8 => ScalarType::U8,
            TokenKind::Bool => ScalarType::Bool,
            other => {
                return Err(LangError::Parse {
                    span,
                    message: format!(
                        "expected scalar type (pubkey, u64, u32, u8, bool), found {other:?}"
                    ),
                });
            }
        };
        self.advance();
        Ok(ty)
    }

    fn parse_instruction(&mut self) -> Result<InstructionDef, LangError> {
        let span = self.expect(&TokenKind::Instruction, "'instruction'")?;
        let name = self.expect_ident("instruction name")?.name;
        self.expect(&TokenKind::LParen, "'('")?;

        let mut params = Vec::new();
        while !matches!(self.peek_kind(), TokenKind::RParen | TokenKind::Eof) {
            params.push(self.parse_param()?);
            if matches!(self.peek_kind(), TokenKind::Comma) {
                self.advance();
            } else if !matches!(self.peek_kind(), TokenKind::RParen) {
                return Err(LangError::Parse {
                    span: self.span(),
                    message: "expected ',' or ')' in instruction parameter list".into(),
                });
            }
        }
        self.expect(&TokenKind::RParen, "')'")?;

        // Return type: -> Result<(), u64>
        self.expect(&TokenKind::Arrow, "'->'")?;
        self.expect(&TokenKind::ResultKw, "'Result'")?;
        self.expect(&TokenKind::Lt, "'<'")?;
        self.expect(&TokenKind::LParen, "'('")?;
        self.expect(&TokenKind::RParen, "')'")?;
        self.expect(&TokenKind::Comma, "','")?;
        self.expect(&TokenKind::U64, "'u64'")?;
        self.expect(&TokenKind::Gt, "'>'")?;

        let mut requires = Vec::new();
        let mut ensures = Vec::new();

        loop {
            match self.peek_kind() {
                TokenKind::Requires => {
                    self.advance();
                    requires.push(self.parse_expr()?);
                }
                TokenKind::Ensures => {
                    self.advance();
                    ensures.push(self.parse_expr()?);
                }
                _ => break,
            }
        }

        let body = self.parse_block()?;

        Ok(InstructionDef {
            name,
            span,
            params,
            requires,
            ensures,
            body,
        })
    }

    fn parse_param(&mut self) -> Result<ParamDef, LangError> {
        let start_span = self.span();
        let mut is_signer = false;
        let mut is_mut = false;

        loop {
            match self.peek_kind() {
                TokenKind::Signer => {
                    if is_signer {
                        return Err(LangError::Parse {
                            span: self.span(),
                            message: "duplicate 'signer' modifier".into(),
                        });
                    }
                    is_signer = true;
                    self.advance();
                }
                TokenKind::Mut => {
                    if is_mut {
                        return Err(LangError::Parse {
                            span: self.span(),
                            message: "duplicate 'mut' modifier".into(),
                        });
                    }
                    is_mut = true;
                    self.advance();
                }
                _ => break,
            }
        }

        let param_ident = self.expect_ident("parameter name")?;
        self.expect(&TokenKind::Colon, "':'")?;

        if matches!(self.peek_kind(), TokenKind::AccountTy) {
            self.advance();
            let mut account_type = None;
            let mut owner_self = false;

            if matches!(self.peek_kind(), TokenKind::Lt) {
                self.advance();
                let ty_ident = self.expect_ident("account type name")?;
                account_type = Some(ty_ident.name);

                if matches!(self.peek_kind(), TokenKind::Comma) {
                    self.advance();
                    self.expect(&TokenKind::Owner, "'owner'")?;
                    self.expect(&TokenKind::Eq, "'='")?;
                    self.expect(&TokenKind::SelfKw, "'self'")?;
                    owner_self = true;
                }

                self.expect(&TokenKind::Gt, "'>'")?;
            }

            Ok(ParamDef::Account(AccountParam {
                name: param_ident.name,
                span: start_span,
                is_signer,
                is_mut,
                account_type,
                owner_self,
            }))
        } else {
            if is_signer || is_mut {
                return Err(LangError::Parse {
                    span: start_span,
                    message: "'signer' and 'mut' modifiers are only valid on Account parameters"
                        .into(),
                });
            }
            let ty = self.parse_scalar_type()?;
            Ok(ParamDef::Scalar(ScalarParam {
                name: param_ident.name,
                span: param_ident.span,
                ty,
            }))
        }
    }

    fn parse_block(&mut self) -> Result<Vec<Stmt>, LangError> {
        self.expect(&TokenKind::LBrace, "'{'")?;
        let mut stmts = Vec::new();
        while !matches!(self.peek_kind(), TokenKind::RBrace | TokenKind::Eof) {
            stmts.push(self.parse_stmt()?);
        }
        self.expect(&TokenKind::RBrace, "'}'")?;
        Ok(stmts)
    }

    fn parse_stmt(&mut self) -> Result<Stmt, LangError> {
        let span = self.span();
        match self.peek_kind() {
            TokenKind::Let => {
                self.advance();
                let name = self.expect_ident("variable name")?.name;
                let ty = if matches!(self.peek_kind(), TokenKind::Colon) {
                    self.advance();
                    Some(self.parse_scalar_type()?)
                } else {
                    None
                };
                self.expect(&TokenKind::Eq, "'='")?;
                let value = self.parse_assign_rhs()?;
                self.expect(&TokenKind::Semi, "';'")?;
                Ok(Stmt::Let {
                    name,
                    ty,
                    value,
                    span,
                })
            }
            TokenKind::If => {
                self.advance();
                let cond = self.parse_expr()?;
                let then_branch = self.parse_block()?;
                let else_branch = if matches!(self.peek_kind(), TokenKind::Else) {
                    self.advance();
                    self.parse_block()?
                } else {
                    Vec::new()
                };
                Ok(Stmt::If {
                    cond,
                    then_branch,
                    else_branch,
                    span,
                })
            }
            TokenKind::Log => {
                self.advance();
                self.expect(&TokenKind::LParen, "'('")?;
                let msg_span = self.span();
                let message = match self.peek_kind().clone() {
                    TokenKind::StringLit(s) => {
                        self.advance();
                        s
                    }
                    other => {
                        return Err(LangError::Parse {
                            span: msg_span,
                            message: format!(
                                "expected string literal in log(...), found {other:?}"
                            ),
                        });
                    }
                };
                self.expect(&TokenKind::RParen, "')'")?;
                self.expect(&TokenKind::Semi, "';'")?;
                Ok(Stmt::Log { message, span })
            }
            TokenKind::Fail => {
                self.advance();
                let code = self.expect_int("u64 error code")?;
                if matches!(self.peek_kind(), TokenKind::Semi) {
                    self.advance();
                }
                Ok(Stmt::Fail { code, span })
            }
            TokenKind::Ok => {
                self.advance();
                if matches!(self.peek_kind(), TokenKind::Semi) {
                    self.advance();
                }
                Ok(Stmt::Ok { span })
            }
            TokenKind::Ident(_) => {
                let target = self.expect_ident("account identifier")?.name;
                self.expect(&TokenKind::Dot, "'.'")?;
                let field = self.expect_ident("field name")?.name;
                self.expect(&TokenKind::Eq, "'='")?;
                let value = self.parse_assign_rhs()?;
                self.expect(&TokenKind::Semi, "';'")?;
                Ok(Stmt::Assign {
                    target,
                    field,
                    value,
                    span,
                })
            }
            other => Err(LangError::Parse {
                span,
                message: format!("unexpected token {other:?} at start of statement"),
            }),
        }
    }

    fn parse_assign_rhs(&mut self) -> Result<AssignRhs, LangError> {
        let expr = self.parse_expr()?;
        if matches!(self.peek_kind(), TokenKind::Else) {
            let else_span = self.advance().span;
            self.expect(&TokenKind::Fail, "'fail'")?;
            let fail_code = self.expect_int("u64 error code")?;
            match expr.expr {
                Expr::CheckedCall { op, left, right } => Ok(AssignRhs::CheckedOrFail {
                    op,
                    left: *left,
                    right: *right,
                    fail_code,
                }),
                _ => Err(LangError::Parse {
                    span: else_span,
                    message: "'else fail <code>' is only valid after checked_add, checked_sub, checked_mul, or checked_div".into(),
                }),
            }
        } else {
            Ok(AssignRhs::Expr(expr))
        }
    }

    fn parse_expr(&mut self) -> Result<SpannedExpr, LangError> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> Result<SpannedExpr, LangError> {
        let mut left = self.parse_and()?;
        while matches!(self.peek_kind(), TokenKind::OrOr) {
            let span = self.advance().span;
            let right = self.parse_and()?;
            left = SpannedExpr {
                expr: Expr::Binary {
                    op: BinOp::Or,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            };
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<SpannedExpr, LangError> {
        let mut left = self.parse_equality()?;
        while matches!(self.peek_kind(), TokenKind::AndAnd) {
            let span = self.advance().span;
            let right = self.parse_equality()?;
            left = SpannedExpr {
                expr: Expr::Binary {
                    op: BinOp::And,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            };
        }
        Ok(left)
    }

    fn parse_equality(&mut self) -> Result<SpannedExpr, LangError> {
        let mut left = self.parse_comparison()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::EqEq => BinOp::Eq,
                TokenKind::BangEq => BinOp::Ne,
                _ => break,
            };
            let span = self.advance().span;
            let right = self.parse_comparison()?;
            left = SpannedExpr {
                expr: Expr::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            };
        }
        Ok(left)
    }

    fn parse_comparison(&mut self) -> Result<SpannedExpr, LangError> {
        let mut left = self.parse_additive()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::Lt => BinOp::Lt,
                TokenKind::Le => BinOp::Le,
                TokenKind::Gt => BinOp::Gt,
                TokenKind::Ge => BinOp::Ge,
                _ => break,
            };
            let span = self.advance().span;
            let right = self.parse_additive()?;
            left = SpannedExpr {
                expr: Expr::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            };
        }
        Ok(left)
    }

    fn parse_additive(&mut self) -> Result<SpannedExpr, LangError> {
        let mut left = self.parse_multiplicative()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::Plus => BinOp::Add,
                TokenKind::Minus => BinOp::Sub,
                _ => break,
            };
            let span = self.advance().span;
            let right = self.parse_multiplicative()?;
            left = SpannedExpr {
                expr: Expr::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            };
        }
        Ok(left)
    }

    fn parse_multiplicative(&mut self) -> Result<SpannedExpr, LangError> {
        let mut left = self.parse_primary()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::Star => BinOp::Mul,
                TokenKind::Slash => BinOp::Div,
                _ => break,
            };
            let span = self.advance().span;
            let right = self.parse_primary()?;
            left = SpannedExpr {
                expr: Expr::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            };
        }
        Ok(left)
    }

    fn parse_primary(&mut self) -> Result<SpannedExpr, LangError> {
        let span = self.span();
        match self.peek_kind().clone() {
            TokenKind::IntLit(v) => {
                self.advance();
                Ok(SpannedExpr {
                    expr: Expr::IntLit(v),
                    span,
                })
            }
            TokenKind::True => {
                self.advance();
                Ok(SpannedExpr {
                    expr: Expr::BoolLit(true),
                    span,
                })
            }
            TokenKind::False => {
                self.advance();
                Ok(SpannedExpr {
                    expr: Expr::BoolLit(false),
                    span,
                })
            }
            TokenKind::Old => {
                self.advance();
                self.expect(&TokenKind::LParen, "'('")?;
                let inner = self.parse_expr()?;
                self.expect(&TokenKind::RParen, "')'")?;
                Ok(SpannedExpr {
                    expr: Expr::Old(Box::new(inner)),
                    span,
                })
            }
            TokenKind::CheckedAdd
            | TokenKind::CheckedSub
            | TokenKind::CheckedMul
            | TokenKind::CheckedDiv => {
                let op = match self.advance().kind {
                    TokenKind::CheckedAdd => CheckedOp::Add,
                    TokenKind::CheckedSub => CheckedOp::Sub,
                    TokenKind::CheckedMul => CheckedOp::Mul,
                    TokenKind::CheckedDiv => CheckedOp::Div,
                    _ => unreachable!(),
                };
                self.expect(&TokenKind::LParen, "'('")?;
                let left = self.parse_expr()?;
                self.expect(&TokenKind::Comma, "','")?;
                let right = self.parse_expr()?;
                self.expect(&TokenKind::RParen, "')'")?;
                Ok(SpannedExpr {
                    expr: Expr::CheckedCall {
                        op,
                        left: Box::new(left),
                        right: Box::new(right),
                    },
                    span,
                })
            }
            TokenKind::LParen => {
                self.advance();
                let inner = self.parse_expr()?;
                self.expect(&TokenKind::RParen, "')'")?;
                Ok(inner)
            }
            TokenKind::Ident(name) => {
                self.advance();
                if matches!(self.peek_kind(), TokenKind::Dot) {
                    self.advance();
                    let field = self.expect_ident("field name")?.name;
                    Ok(SpannedExpr {
                        expr: Expr::FieldAccess {
                            target: name,
                            field,
                        },
                        span,
                    })
                } else {
                    Ok(SpannedExpr {
                        expr: Expr::Ident(name),
                        span,
                    })
                }
            }
            other => {
                // Keep peek_next_kind referenced for future disambiguation without dead-code warning.
                let _ = self.peek_next_kind();
                Err(LangError::Parse {
                    span,
                    message: format!("expected expression, found {other:?}"),
                })
            }
        }
    }
}
