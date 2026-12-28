//! Solana public keys and program derived addresses.

use curve25519_dalek::edwards::CompressedEdwardsY;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::fmt;

/// A 32-byte Solana public key, displayed as base58.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Pubkey(pub [u8; 32]);

impl Pubkey {
    pub const fn new(bytes: [u8; 32]) -> Self {
        Pubkey(bytes)
    }

    /// Parses a base58 public key. The decoded value must be exactly 32 bytes.
    pub fn parse(s: &str) -> Result<Self, String> {
        let bytes = bs58::decode(s)
            .into_vec()
            .map_err(|e| format!("invalid base58 public key '{s}': {e}"))?;
        let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
            format!("public key '{s}' decodes to {} bytes, expected 32", v.len())
        })?;
        Ok(Pubkey(arr))
    }

    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        let arr: [u8; 32] = bytes.try_into().ok()?;
        Some(Pubkey(arr))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// True when the bytes decompress to a point on the ed25519 curve.
    /// Program derived addresses are required to be off the curve.
    pub fn is_on_curve(&self) -> bool {
        CompressedEdwardsY(self.0).decompress().is_some()
    }
}

impl fmt::Display for Pubkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&bs58::encode(self.0).into_string())
    }
}

impl fmt::Debug for Pubkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Pubkey({})", self)
    }
}

impl Serialize for Pubkey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Pubkey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Pubkey::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Finds the canonical program derived address for `seeds` and `program_id`,
/// trying bumps from 255 down to 0 and skipping candidates on the curve.
pub fn find_program_address(seeds: &[&[u8]], program_id: &Pubkey) -> Option<(Pubkey, u8)> {
    for bump in (0..=255u8).rev() {
        let mut hasher = Sha256::new();
        for seed in seeds {
            hasher.update(seed);
        }
        hasher.update([bump]);
        hasher.update(program_id.0);
        hasher.update(b"ProgramDerivedAddress");
        let hash: [u8; 32] = hasher.finalize().into();
        let candidate = Pubkey(hash);
        if !candidate.is_on_curve() {
            return Some((candidate, bump));
        }
    }
    None
}

/// The BPF Upgradeable Loader program id.
pub const BPF_UPGRADEABLE_LOADER: &str = "BPFLoaderUpgradeab1e11111111111111111111111";
/// The SPL Token program id.
pub const SPL_TOKEN: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
/// The Token-2022 program id.
pub const TOKEN_2022: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
/// The Metaplex Token Metadata program id.
pub const METAPLEX_METADATA: &str = "metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s";

/// Derives the Metaplex Token Metadata PDA for a mint:
/// seeds `["metadata", metadata_program, mint]`.
pub fn metadata_pda(mint: &Pubkey) -> Option<(Pubkey, u8)> {
    let program = Pubkey::parse(METAPLEX_METADATA).ok()?;
    find_program_address(
        &[b"metadata", program.as_bytes(), mint.as_bytes()],
        &program,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_known_metadata_pda() {
        let mint = Pubkey::parse("5tConchMtiR35zP76Vbz1uv8xoG5APhwchX36Cj8base").unwrap();
        let (pda, bump) = metadata_pda(&mint).unwrap();
        assert_eq!(
            pda.to_string(),
            "3nt5XWDokEjYK3qY8Y3GH95kttAbnQeURG6xa7SERUHE"
        );
        assert_eq!(bump, 253);
        assert!(!pda.is_on_curve());
    }

    #[test]
    fn rejects_bad_pubkeys() {
        assert!(Pubkey::parse("not-base58-0OIl").is_err());
        assert!(Pubkey::parse("abc").is_err());
        assert_eq!(
            Pubkey::parse("11111111111111111111111111111111").unwrap().0,
            [0u8; 32]
        );
    }
}
