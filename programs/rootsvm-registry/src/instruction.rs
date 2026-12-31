//! Instruction tags and instruction data decoding.

use pinocchio::error::ProgramError;

pub const COMMIT: u8 = 0;
pub const ATTEST: u8 = 1;
pub const REVOKE_ATTESTATION: u8 = 2;

pub const MAX_EVIDENCE_URI_LEN: usize = 96;

/// Commit data after the tag: hash_kind (1), bytecode_hash (32).
pub struct CommitData {
    pub hash_kind: u8,
    pub bytecode_hash: [u8; 32],
}

impl CommitData {
    pub fn unpack(data: &[u8]) -> Result<Self, ProgramError> {
        let [hash_kind, hash @ ..] = data else {
            return Err(ProgramError::InvalidInstructionData);
        };
        let bytecode_hash: [u8; 32] = hash
            .try_into()
            .map_err(|_| ProgramError::InvalidInstructionData)?;
        if *hash_kind > 1 {
            return Err(ProgramError::InvalidInstructionData);
        }
        Ok(Self {
            hash_kind: *hash_kind,
            bytecode_hash,
        })
    }
}

/// Attest data after the tag: link_kind (1), status (1), nonce (1),
/// evidence_hash (32), uri_len (1), uri (uri_len).
pub struct AttestData<'a> {
    pub link_kind: u8,
    pub status: u8,
    pub nonce: u8,
    pub evidence_hash: [u8; 32],
    pub evidence_uri: &'a [u8],
}

impl<'a> AttestData<'a> {
    pub fn unpack(data: &'a [u8]) -> Result<Self, ProgramError> {
        let [link_kind, status, nonce, rest @ ..] = data else {
            return Err(ProgramError::InvalidInstructionData);
        };
        if rest.len() < 33 {
            return Err(ProgramError::InvalidInstructionData);
        }
        let (evidence_hash, rest) = rest.split_at(32);
        let uri_len = rest[0] as usize;
        let evidence_uri = &rest[1..];
        if uri_len > MAX_EVIDENCE_URI_LEN || evidence_uri.len() != uri_len {
            return Err(ProgramError::InvalidInstructionData);
        }
        if *link_kind > 4 || *status > 2 {
            return Err(ProgramError::InvalidInstructionData);
        }
        Ok(Self {
            link_kind: *link_kind,
            status: *status,
            nonce: *nonce,
            evidence_hash: evidence_hash.try_into().unwrap(),
            evidence_uri,
        })
    }
}

/// RevokeAttestation carries no data after the tag.
pub fn unpack_revoke(data: &[u8]) -> Result<(), ProgramError> {
    if data.is_empty() {
        Ok(())
    } else {
        Err(ProgramError::InvalidInstructionData)
    }
}
