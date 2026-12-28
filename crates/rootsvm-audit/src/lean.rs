//! Read-only client for the public Lean Client API.

use crate::hash::HashMatch;
use crate::pubkey::Pubkey;
use crate::syscalls::{decode_unmodelled_syscall_flag, DecodedFlag};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;
use std::time::Duration;
use thiserror::Error;

/// Default public Lean Client API base URL.
pub const DEFAULT_LEAN_API_URL: &str = "https://leanclient.app";

#[derive(Debug, Error)]
pub enum LeanError {
    #[error("Lean Client request to {url} failed: {reason}")]
    Transport { url: String, reason: String },
    #[error("Lean Client {url} returned HTTP {status}")]
    Status { url: String, status: u16 },
    #[error("Lean Client {url} returned invalid JSON: {reason}")]
    Malformed { url: String, reason: String },
}

/// What a receipt proves about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Subject {
    Model,
    Source,
    Bytecode,
    Unspecified,
}

impl Subject {
    fn parse(s: Option<&str>) -> Self {
        match s {
            Some("model") => Subject::Model,
            Some("source") => Subject::Source,
            Some("bytecode") => Subject::Bytecode,
            _ => Subject::Unspecified,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Subject::Model => "model",
            Subject::Source => "source",
            Subject::Bytecode => "bytecode",
            Subject::Unspecified => "unspecified",
        }
    }
}

/// Where a receipt was listed in the program response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptOrigin {
    /// A directory submission (`free_proofs`).
    Directory,
    /// A proof recorded for a bounty (`properties`).
    Bounty,
}

/// How a receipt's `build_hash` relates to the deployed ELF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildBinding {
    /// `build_hash` equals the padded on-chain SHA-256.
    MatchesPadded,
    /// `build_hash` equals the stripped on-chain SHA-256.
    MatchesStripped,
    /// `build_hash` equals both digests.
    MatchesBoth,
    /// `build_hash` equals neither on-chain digest.
    Differs,
    /// The receipt carries no `build_hash`.
    NoBuildHash,
}

impl BuildBinding {
    pub fn matches_chain(self) -> bool {
        matches!(
            self,
            BuildBinding::MatchesPadded | BuildBinding::MatchesStripped | BuildBinding::MatchesBoth
        )
    }

    pub fn label(self) -> &'static str {
        match self {
            BuildBinding::MatchesPadded => "build_hash matches padded SHA-256",
            BuildBinding::MatchesStripped => "build_hash matches stripped SHA-256",
            BuildBinding::MatchesBoth => "build_hash matches padded and stripped SHA-256",
            BuildBinding::Differs => "build_hash differs from on-chain ELF",
            BuildBinding::NoBuildHash => "no build_hash",
        }
    }
}

/// A Lean Client receipt attributed to the inspected program.
#[derive(Debug, Clone, Serialize)]
pub struct Receipt {
    pub id: String,
    pub origin: ReceiptOrigin,
    /// Program address recorded on the receipt.
    pub program: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub statement_hash: Option<String>,
    pub subject: Subject,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_hash: Option<String>,
    pub build_binding: BuildBinding,
    pub flags: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub decoded_flags: Vec<DecodedFlag>,
    pub unmodelled_syscall: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bounty: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub standard: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prover: Option<String>,
    /// Theorem printed by the Lean kernel, when the statement record provides it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub theorem: Option<String>,
    /// True when the receipt state is absent or `accepted`.
    pub accepted: bool,
}

/// A receipt listed under the program but recorded for a different program address.
#[derive(Debug, Clone, Serialize)]
pub struct ExcludedReceipt {
    pub id: String,
    pub recorded_program: Option<String>,
    pub reason: String,
}

/// Lean Client facts reported for the program listing.
#[derive(Debug, Clone, Default, Serialize)]
pub struct LeanFacts {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frozen: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    pub warnings: Vec<String>,
}

/// Result of looking up one program on Lean Client.
#[derive(Debug, Clone, Serialize)]
pub struct LeanLookup {
    pub api_url: String,
    /// Whether Lean Client lists this exact program address.
    pub listed: bool,
    pub facts: LeanFacts,
    pub receipts: Vec<Receipt>,
    pub excluded_receipts: Vec<ExcludedReceipt>,
    /// Non-fatal problems, such as a statement record that could not be fetched.
    pub notes: Vec<String>,
}

pub struct LeanClient {
    base: String,
    agent: ureq::Agent,
}

impl LeanClient {
    pub fn new(base: impl Into<String>) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(60))
            .user_agent(concat!("rootsvm/", env!("CARGO_PKG_VERSION")))
            .build();
        LeanClient {
            base: base.into().trim_end_matches('/').to_string(),
            agent,
        }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    /// GET `path`. Returns `Ok(None)` on HTTP 404.
    fn get(&self, path: &str) -> Result<Option<Value>, LeanError> {
        let url = format!("{}{}", self.base, path);
        match self.agent.get(&url).call() {
            Ok(resp) => {
                let v: Value = resp.into_json().map_err(|e| LeanError::Malformed {
                    url,
                    reason: e.to_string(),
                })?;
                Ok(Some(v))
            }
            Err(ureq::Error::Status(404, _)) => Ok(None),
            Err(ureq::Error::Status(status, _)) => Err(LeanError::Status { url, status }),
            Err(e) => Err(LeanError::Transport {
                url,
                reason: e.to_string(),
            }),
        }
    }

    /// Looks up receipts for exactly `program` and binds their build hashes to the on-chain digests.
    pub fn lookup(
        &self,
        program: &Pubkey,
        padded_sha256: &str,
        stripped_sha256: &str,
    ) -> Result<LeanLookup, LeanError> {
        let target = program.to_string();
        let mut lookup = LeanLookup {
            api_url: self.base.clone(),
            listed: false,
            facts: LeanFacts::default(),
            receipts: Vec::new(),
            excluded_receipts: Vec::new(),
            notes: Vec::new(),
        };
        let Some(body) = self.get(&format!("/api/programs/{target}"))? else {
            return Ok(lookup);
        };
        let Some(p) = body.get("program").filter(|p| p.is_object()) else {
            return Ok(lookup);
        };
        match p.get("address").and_then(Value::as_str) {
            Some(a) if a == target => {}
            other => {
                lookup.excluded_receipts.push(ExcludedReceipt {
                    id: String::new(),
                    recorded_program: other.map(str::to_string),
                    reason: "Lean Client returned a listing for a different program address".into(),
                });
                return Ok(lookup);
            }
        }
        lookup.listed = true;
        lookup.facts = LeanFacts {
            name: p
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            frozen: p
                .pointer("/facts/frozen")
                .and_then(Value::as_str)
                .map(str::to_string),
            code_sha256: p
                .pointer("/facts/code_sha256")
                .and_then(Value::as_str)
                .map(str::to_string),
            tier: p.get("tier").and_then(Value::as_str).map(str::to_string),
            warnings: string_list(p.get("warnings")),
        };

        let mut seen = BTreeSet::new();
        let groups = [
            (ReceiptOrigin::Directory, p.get("free_proofs")),
            (ReceiptOrigin::Bounty, p.get("properties")),
        ];
        for (origin, list) in groups {
            let Some(items) = list.and_then(Value::as_array) else {
                continue;
            };
            for item in items {
                let id = item
                    .get("id")
                    .and_then(Value::as_str)
                    .or_else(|| item.get("statement_hash").and_then(Value::as_str))
                    .unwrap_or("")
                    .to_string();
                let statement_hash = item
                    .get("statement_hash")
                    .and_then(Value::as_str)
                    .map(str::to_string);

                // Fetch the statement record for subject, flags and the program it names.
                let statement = match &statement_hash {
                    Some(h) if is_hex64(h) => match self.get(&format!("/api/statements/{h}")) {
                        Ok(v) => v,
                        Err(e) => {
                            lookup.notes.push(format!("statement {h}: {e}"));
                            None
                        }
                    },
                    _ => None,
                };

                // Strict attribution: the receipt must name this exact program address.
                let recorded = item
                    .get("program")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| {
                        statement
                            .as_ref()
                            .and_then(|s| s.pointer("/meta/program"))
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    });
                match recorded.as_deref() {
                    Some(r) if r == target => {}
                    other => {
                        lookup.excluded_receipts.push(ExcludedReceipt {
                            id,
                            recorded_program: other.map(str::to_string),
                            reason: if other.is_some() {
                                "receipt is recorded for a different program address".into()
                            } else {
                                "receipt does not record a program address".into()
                            },
                        });
                        continue;
                    }
                }
                if let Some(meta_program) = statement
                    .as_ref()
                    .and_then(|s| s.pointer("/meta/program"))
                    .and_then(Value::as_str)
                {
                    if meta_program != target {
                        lookup.excluded_receipts.push(ExcludedReceipt {
                            id,
                            recorded_program: Some(meta_program.to_string()),
                            reason: "statement metadata names a different program address".into(),
                        });
                        continue;
                    }
                }
                let dedup_key = statement_hash.clone().unwrap_or_else(|| id.clone());
                if !seen.insert(dedup_key) {
                    continue;
                }

                let subject_str = statement
                    .as_ref()
                    .and_then(|s| s.get("subject"))
                    .and_then(Value::as_str)
                    .or_else(|| item.get("subject").and_then(Value::as_str));
                let mut flags = statement
                    .as_ref()
                    .map(|s| string_list(s.get("flags")))
                    .unwrap_or_default();
                if flags.is_empty() {
                    flags = string_list(item.get("flags"));
                }
                if flags.is_empty() {
                    if let Some(rec) = item.pointer("/verdict/record").and_then(Value::as_str) {
                        if let Ok(v) = serde_json::from_str::<Value>(rec) {
                            flags = string_list(v.get("flags"));
                        }
                    }
                }
                let build_hash = item
                    .get("build_hash")
                    .and_then(Value::as_str)
                    .or_else(|| {
                        statement
                            .as_ref()
                            .and_then(|s| s.get("build_hash"))
                            .and_then(Value::as_str)
                    })
                    .map(|s| s.to_ascii_lowercase());
                let build_binding = match build_hash.as_deref() {
                    None => BuildBinding::NoBuildHash,
                    Some(b) if b == padded_sha256 && b == stripped_sha256 => {
                        BuildBinding::MatchesBoth
                    }
                    Some(b) if b == padded_sha256 => BuildBinding::MatchesPadded,
                    Some(b) if b == stripped_sha256 => BuildBinding::MatchesStripped,
                    Some(_) => BuildBinding::Differs,
                };
                let state = item
                    .get("state")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let accepted = match state.as_deref() {
                    Some(s) => s == "accepted",
                    None => item
                        .pointer("/verdict/result")
                        .and_then(Value::as_str)
                        .map(|r| r == "accepted")
                        .unwrap_or(true),
                };
                let theorem = statement
                    .as_ref()
                    .and_then(|s| s.get("kernel_print"))
                    .and_then(Value::as_str)
                    .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "));
                let decoded_flags: Vec<DecodedFlag> = flags
                    .iter()
                    .filter_map(|f| decode_unmodelled_syscall_flag(f))
                    .collect();
                let unmodelled_syscall = flags.iter().any(|f| f.starts_with("UNMODELLED_SYSCALL"));
                lookup.receipts.push(Receipt {
                    id,
                    origin,
                    program: target.clone(),
                    title: item
                        .get("title")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    state,
                    statement_hash,
                    subject: Subject::parse(subject_str),
                    build_hash,
                    build_binding,
                    flags,
                    decoded_flags,
                    unmodelled_syscall,
                    bounty: item
                        .get("bounty")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    standard: item
                        .get("standard")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    slot: item.get("slot").and_then(Value::as_str).map(str::to_string),
                    prover: item
                        .get("prover")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    theorem,
                    accepted,
                });
            }
        }
        Ok(lookup)
    }

    /// Fetches a public round listing (`/api/rounds/{id}`).
    pub fn round(&self, id: &str) -> Result<Option<Value>, LeanError> {
        if id.is_empty()
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Ok(None);
        }
        self.get(&format!("/api/rounds/{id}"))
    }
}

fn string_list(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

impl From<HashMatch> for BuildBinding {
    fn from(m: HashMatch) -> Self {
        match m {
            HashMatch::Padded => BuildBinding::MatchesPadded,
            HashMatch::Stripped => BuildBinding::MatchesStripped,
            HashMatch::Both => BuildBinding::MatchesBoth,
            HashMatch::Neither => BuildBinding::Differs,
        }
    }
}
