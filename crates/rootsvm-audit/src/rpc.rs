//! Minimal read-only Solana JSON-RPC client.

use crate::pubkey::Pubkey;
use base64::Engine;
use serde_json::{json, Value};
use std::time::Duration;
use thiserror::Error;

/// Default public mainnet RPC endpoint.
pub const DEFAULT_RPC_URL: &str = "https://api.mainnet-beta.solana.com";

#[derive(Debug, Error)]
pub enum RpcError {
    #[error("RPC request to {url} failed: {reason}")]
    Transport { url: String, reason: String },
    #[error("RPC {method} returned an error: {message}")]
    Rpc { method: String, message: String },
    #[error("RPC {method} returned an unexpected response: {reason}")]
    Malformed { method: String, reason: String },
}

/// A fetched account.
#[derive(Debug, Clone)]
pub struct Account {
    pub owner: Pubkey,
    pub executable: bool,
    pub lamports: u64,
    pub data: Vec<u8>,
}

/// Read-only JSON-RPC client. Only `getAccountInfo` and `getSlot` are used.
pub struct RpcClient {
    url: String,
    agent: ureq::Agent,
}

impl RpcClient {
    pub fn new(url: impl Into<String>) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(60))
            .user_agent(concat!("rootsvm/", env!("CARGO_PKG_VERSION")))
            .build();
        RpcClient {
            url: url.into(),
            agent,
        }
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        let response =
            self.agent
                .post(&self.url)
                .send_json(body)
                .map_err(|e| RpcError::Transport {
                    url: self.url.clone(),
                    reason: e.to_string(),
                })?;
        let value: Value = response.into_json().map_err(|e| RpcError::Malformed {
            method: method.into(),
            reason: e.to_string(),
        })?;
        if let Some(err) = value.get("error") {
            let message = err
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| err.to_string());
            return Err(RpcError::Rpc {
                method: method.into(),
                message,
            });
        }
        value
            .get("result")
            .cloned()
            .ok_or_else(|| RpcError::Malformed {
                method: method.into(),
                reason: "missing result".into(),
            })
    }

    /// Current slot at finalized commitment.
    pub fn get_slot(&self) -> Result<u64, RpcError> {
        let r = self.call("getSlot", json!([{ "commitment": "finalized" }]))?;
        r.as_u64().ok_or_else(|| RpcError::Malformed {
            method: "getSlot".into(),
            reason: "slot is not a number".into(),
        })
    }

    /// Fetches an account at finalized commitment. `Ok(None)` when the account does not exist.
    pub fn get_account(&self, address: &Pubkey) -> Result<Option<Account>, RpcError> {
        let method = "getAccountInfo";
        let r = self.call(
            method,
            json!([address.to_string(), { "encoding": "base64", "commitment": "finalized" }]),
        )?;
        let value = r.get("value").ok_or_else(|| RpcError::Malformed {
            method: method.into(),
            reason: "missing value".into(),
        })?;
        if value.is_null() {
            return Ok(None);
        }
        let malformed = |reason: String| RpcError::Malformed {
            method: method.into(),
            reason,
        };
        let owner = value
            .get("owner")
            .and_then(Value::as_str)
            .ok_or_else(|| malformed("missing owner".into()))
            .and_then(|s| Pubkey::parse(s).map_err(malformed))?;
        let data_field = value
            .get("data")
            .ok_or_else(|| malformed("missing data".into()))?;
        let encoded = match data_field {
            Value::Array(items) => items.first().and_then(Value::as_str),
            Value::String(s) => Some(s.as_str()),
            _ => None,
        }
        .ok_or_else(|| malformed("data is not base64".into()))?;
        let data = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|e| malformed(format!("base64 decode failed: {e}")))?;
        Ok(Some(Account {
            owner,
            executable: value
                .get("executable")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            lamports: value.get("lamports").and_then(Value::as_u64).unwrap_or(0),
            data,
        }))
    }
}
