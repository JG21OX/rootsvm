//! Tokenizer for the RootSVM language (`.rsvm`).

use crate::error::{LangError, Span};

/// Lexical token kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    // Keywords
    Program,
    Sbpf,
    Syscalls,
    Account,
    Invariant,
    Instruction,
    Signer,
    Mut,
    Owner,
    SelfKw,
    Requires,
    Ensures,
    Old,
    Else,
    Fail,
    Ok,
    If,
    Let,
    ResultKw,
    AccountTy,
    Pubkey,
    U64,
    U32,
    U8,
    Bool,
    True,
    False,
    CheckedAdd,
    CheckedSub,
    CheckedMul,
    CheckedDiv,
    Log,

    // Identifiers and literals
    Ident(String),
    IntLit(u64),
    StringLit(String),

    // Operators
    EqEq,
    BangEq,
    Le,
    Ge,
    Lt,
    Gt,
    AndAnd,
    OrOr,
    Plus,
    Minus,
    Star,
    Slash,
    Eq,
    Arrow,

    // Punctuation
    LBrace,
    RBrace,
    LParen,
    RParen,
    Comma,
    Colon,
    Semi,
    Dot,

    Eof,
}

/// Token with source span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

/// Tokenizes a `.rsvm` source string into a vector of tokens ending with `TokenKind::Eof`.
pub fn tokenize(src: &str) -> Result<Vec<Token>, LangError> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;
    let mut tokens = Vec::new();

    while i < len {
        let b = bytes[i];

        // Whitespace
        if b == b' ' || b == b'\t' || b == b'\r' {
            i += 1;
            col += 1;
            continue;
        }
        if b == b'\n' {
            i += 1;
            line += 1;
            col = 1;
            continue;
        }

        // Line comment: // ...
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            col += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
                col += 1;
            }
            continue;
        }

        // Block comment: /* ... */
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let start_span = Span::new(line, col);
            i += 2;
            col += 2;
            let mut closed = false;
            while i + 1 < len {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    col += 2;
                    closed = true;
                    break;
                }
                if bytes[i] == b'\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 1;
                }
                i += 1;
            }
            if !closed {
                return Err(LangError::Lex {
                    span: start_span,
                    message: "unterminated block comment".into(),
                });
            }
            continue;
        }

        let span = Span::new(line, col);

        // String literal
        if b == b'"' {
            i += 1;
            col += 1;
            let mut out = String::new();
            let mut terminated = false;
            while i < len {
                let ch = bytes[i];
                if ch == b'"' {
                    i += 1;
                    col += 1;
                    terminated = true;
                    break;
                }
                if ch == b'\n' {
                    return Err(LangError::Lex {
                        span,
                        message: "unterminated string literal".into(),
                    });
                }
                if ch == b'\\' {
                    i += 1;
                    col += 1;
                    if i >= len {
                        return Err(LangError::Lex {
                            span,
                            message: "unterminated escape sequence".into(),
                        });
                    }
                    let esc = match bytes[i] {
                        b'n' => '\n',
                        b't' => '\t',
                        b'r' => '\r',
                        b'"' => '"',
                        b'\\' => '\\',
                        other => {
                            return Err(LangError::Lex {
                                span: Span::new(line, col),
                                message: format!("unknown escape sequence '\\{}'", other as char),
                            });
                        }
                    };
                    out.push(esc);
                    i += 1;
                    col += 1;
                } else {
                    // Advance one UTF-8 char
                    let ch_str = &src[i..];
                    let c = ch_str.chars().next().ok_or_else(|| LangError::Lex {
                        span: Span::new(line, col),
                        message: "invalid UTF-8 in string literal".into(),
                    })?;
                    out.push(c);
                    i += c.len_utf8();
                    col += 1;
                }
            }
            if !terminated {
                return Err(LangError::Lex {
                    span,
                    message: "unterminated string literal".into(),
                });
            }
            tokens.push(Token {
                kind: TokenKind::StringLit(out),
                span,
            });
            continue;
        }

        // Integer literal (decimal or 0x hex)
        if b.is_ascii_digit() {
            let start = i;
            if b == b'0' && i + 1 < len && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
                i += 2;
                col += 2;
                let hex_start = i;
                while i < len && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
                    i += 1;
                    col += 1;
                }
                let raw: String = src[hex_start..i].chars().filter(|&c| c != '_').collect();
                if raw.is_empty() {
                    return Err(LangError::Lex {
                        span,
                        message: "empty hexadecimal integer literal".into(),
                    });
                }
                let val = u64::from_str_radix(&raw, 16).map_err(|_| LangError::Lex {
                    span,
                    message: format!("invalid hexadecimal integer literal '{}'", &src[start..i]),
                })?;
                tokens.push(Token {
                    kind: TokenKind::IntLit(val),
                    span,
                });
            } else {
                while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                    i += 1;
                    col += 1;
                }
                let raw: String = src[start..i].chars().filter(|&c| c != '_').collect();
                let val = raw.parse::<u64>().map_err(|_| LangError::Lex {
                    span,
                    message: format!("integer literal '{}' out of u64 range", &src[start..i]),
                })?;
                tokens.push(Token {
                    kind: TokenKind::IntLit(val),
                    span,
                });
            }
            continue;
        }

        // Identifier or keyword
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
                col += 1;
            }
            let ident = &src[start..i];
            let kind = match ident {
                "program" => TokenKind::Program,
                "sbpf" => TokenKind::Sbpf,
                "syscalls" => TokenKind::Syscalls,
                "account" => TokenKind::Account,
                "invariant" => TokenKind::Invariant,
                "instruction" => TokenKind::Instruction,
                "signer" => TokenKind::Signer,
                "mut" => TokenKind::Mut,
                "owner" => TokenKind::Owner,
                "self" => TokenKind::SelfKw,
                "requires" => TokenKind::Requires,
                "ensures" => TokenKind::Ensures,
                "old" => TokenKind::Old,
                "else" => TokenKind::Else,
                "fail" => TokenKind::Fail,
                "ok" => TokenKind::Ok,
                "if" => TokenKind::If,
                "let" => TokenKind::Let,
                "Result" => TokenKind::ResultKw,
                "Account" => TokenKind::AccountTy,
                "pubkey" => TokenKind::Pubkey,
                "u64" => TokenKind::U64,
                "u32" => TokenKind::U32,
                "u8" => TokenKind::U8,
                "bool" => TokenKind::Bool,
                "true" => TokenKind::True,
                "false" => TokenKind::False,
                "checked_add" => TokenKind::CheckedAdd,
                "checked_sub" => TokenKind::CheckedSub,
                "checked_mul" => TokenKind::CheckedMul,
                "checked_div" => TokenKind::CheckedDiv,
                "log" => TokenKind::Log,
                _ => TokenKind::Ident(ident.to_string()),
            };
            tokens.push(Token { kind, span });
            continue;
        }

        // Two-character operators
        if i + 1 < len {
            let pair = (b, bytes[i + 1]);
            let two = match pair {
                (b'=', b'=') => Some(TokenKind::EqEq),
                (b'!', b'=') => Some(TokenKind::BangEq),
                (b'<', b'=') => Some(TokenKind::Le),
                (b'>', b'=') => Some(TokenKind::Ge),
                (b'&', b'&') => Some(TokenKind::AndAnd),
                (b'|', b'|') => Some(TokenKind::OrOr),
                (b'-', b'>') => Some(TokenKind::Arrow),
                _ => None,
            };
            if let Some(kind) = two {
                tokens.push(Token { kind, span });
                i += 2;
                col += 2;
                continue;
            }
        }

        // Single-character operators and punctuation
        let one = match b {
            b'<' => Some(TokenKind::Lt),
            b'>' => Some(TokenKind::Gt),
            b'+' => Some(TokenKind::Plus),
            b'-' => Some(TokenKind::Minus),
            b'*' => Some(TokenKind::Star),
            b'/' => Some(TokenKind::Slash),
            b'=' => Some(TokenKind::Eq),
            b'{' => Some(TokenKind::LBrace),
            b'}' => Some(TokenKind::RBrace),
            b'(' => Some(TokenKind::LParen),
            b')' => Some(TokenKind::RParen),
            b',' => Some(TokenKind::Comma),
            b':' => Some(TokenKind::Colon),
            b';' => Some(TokenKind::Semi),
            b'.' => Some(TokenKind::Dot),
            _ => None,
        };
        if let Some(kind) = one {
            tokens.push(Token { kind, span });
            i += 1;
            col += 1;
            continue;
        }

        return Err(LangError::Lex {
            span,
            message: format!("unexpected character '{}'", b as char),
        });
    }

    tokens.push(Token {
        kind: TokenKind::Eof,
        span: Span::new(line, col),
    });
    Ok(tokens)
}
