//! Source spans and compiler error types.

use std::fmt;
use thiserror::Error;

/// One-based line and column location in a `.rsvm` source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub line: usize,
    pub col: usize,
}

impl Span {
    pub const fn new(line: usize, col: usize) -> Self {
        Self { line, col }
    }
}

impl fmt::Display for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.line, self.col)
    }
}

/// Error returned during lexing, parsing, static checking, or code emission.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum LangError {
    #[error("lex error at {span}: {message}")]
    Lex { span: Span, message: String },

    #[error("parse error at {span}: {message}")]
    Parse { span: Span, message: String },

    #[error("check error at {span}: {message}")]
    Check { span: Span, message: String },

    #[error("emit error: {message}")]
    Emit { message: String },
}
