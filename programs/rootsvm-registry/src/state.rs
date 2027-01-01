//! Commitment and attestation account layouts.

use pinocchio::Address;

pub const VERSION: u8 = 1;

pub const COMMITMENT_DISCRIMINATOR: [u8; 8] = *b"RSVMCMT1";
pub const COMMITMENT_SEED: &[u8] = b"commitment";
pub const COMMITMENT_LEN: usize = 164;
/// Commitment flag bit 0: the target was frozen when committed.
pub const FLAG_TARGET_FROZEN: u8 = 1;

pub const ATTESTATION_DISCRIMINATOR: [u8; 8] = *b"RSVMATT1";
pub const ATTESTATION_SEED: &[u8] = b"attestation";
pub const ATTESTATION_LEN: usize = 232;
pub const EVIDENCE_URI_LEN: usize = 96;
pub const ATTESTATION_ACTIVE: u8 = 0;
pub const ATTESTATION_REVOKED: u8 = 1;

pub const LOADER_PROGRAM_STATE: u32 = 2;
pub const LOADER_PROGRAMDATA_STATE: u32 = 3;
pub const PROGRAM_ACCOUNT_LEN: usize = 36;
pub const PROGRAMDATA_HEADER_LEN: usize = 45;

fn read_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap())
}

fn read_u64(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
}

fn read_address(data: &[u8], offset: usize) -> Address {
    Address::new_from_array(data[offset..offset + 32].try_into().unwrap())
}

/// ProgramData address stored in a loader Program account.
pub fn program_programdata_address(data: &[u8]) -> Address {
    read_address(data, 4)
}

pub fn loader_state(data: &[u8]) -> u32 {
    read_u32(data, 0)
}

/// Upgrade authority recorded in a ProgramData account.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UpgradeAuthority {
    /// Option byte 0. Bytes 13..45 may hold a former authority and are ignored.
    Frozen,
    Upgradeable(Address),
}

pub struct ProgramDataHeader {
    pub deploy_slot: u64,
    pub upgrade_authority: UpgradeAuthority,
}

/// Decodes a ProgramData header. `data` must be at least 45 bytes and start
/// with state 3. Returns `None` if the option byte is neither 0 nor 1.
pub fn decode_programdata_header(data: &[u8]) -> Option<ProgramDataHeader> {
    let upgrade_authority = match data[12] {
        0 => UpgradeAuthority::Frozen,
        1 => UpgradeAuthority::Upgradeable(read_address(data, 13)),
        _ => return None,
    };
    Some(ProgramDataHeader {
        deploy_slot: read_u64(data, 4),
        upgrade_authority,
    })
}

pub struct Commitment {
    pub bump: u8,
    pub flags: u8,
    pub hash_kind: u8,
    pub target_program: Address,
    pub target_programdata: Address,
    pub bytecode_hash: [u8; 32],
    pub committer: Address,
    pub deploy_slot: u64,
    pub commit_slot: u64,
    pub programdata_len: u32, // ProgramData account's data length in bytes, including the 45-byte header.
}

impl Commitment {
    /// Decodes a commitment. `data` must be exactly `COMMITMENT_LEN` bytes.
    /// Returns `None` unless the discriminator and version match, the flags
    /// and hash kind are known values, and the reserved bytes are zero.
    pub fn unpack(data: &[u8]) -> Option<Self> {
        if data[..8] != COMMITMENT_DISCRIMINATOR
            || data[8] != VERSION
            || data[10] & !FLAG_TARGET_FROZEN != 0
            || data[11] > 1
            || data[160..164] != [0; 4]
        {
            return None;
        }
        Some(Self {
            bump: data[9],
            flags: data[10],
            hash_kind: data[11],
            target_program: read_address(data, 12),
            target_programdata: read_address(data, 44),
            bytecode_hash: data[76..108].try_into().unwrap(),
            committer: read_address(data, 108),
            deploy_slot: read_u64(data, 140),
            commit_slot: read_u64(data, 148),
            programdata_len: read_u32(data, 156),
        })
    }

    pub fn pack(&self, out: &mut [u8]) {
        out[..8].copy_from_slice(&COMMITMENT_DISCRIMINATOR);
        out[8] = VERSION;
        out[9] = self.bump;
        out[10] = self.flags;
        out[11] = self.hash_kind;
        out[12..44].copy_from_slice(self.target_program.as_array());
        out[44..76].copy_from_slice(self.target_programdata.as_array());
        out[76..108].copy_from_slice(&self.bytecode_hash);
        out[108..140].copy_from_slice(self.committer.as_array());
        out[140..148].copy_from_slice(&self.deploy_slot.to_le_bytes());
        out[148..156].copy_from_slice(&self.commit_slot.to_le_bytes());
        out[156..160].copy_from_slice(&self.programdata_len.to_le_bytes());
        out[160..164].fill(0);
    }
}

pub struct Attestation {
    pub bump: u8,
    pub link_kind: u8,
    pub status: u8,
    pub state: u8,
    pub nonce: u8,
    pub evidence_uri_len: u8,
    pub commitment: Address,
    pub verifier: Address,
    pub evidence_hash: [u8; 32],
    pub attested_slot: u64,
    pub revoked_slot: u64,
    pub evidence_uri: [u8; EVIDENCE_URI_LEN],
}

impl Attestation {
    /// Decodes an attestation. `data` must be exactly `ATTESTATION_LEN`
    /// bytes. Returns `None` unless the discriminator and version match, the
    /// enum bytes are known values, the URI length is in range, and the
    /// reserved bytes and URI padding are zero.
    pub fn unpack(data: &[u8]) -> Option<Self> {
        if data[..8] != ATTESTATION_DISCRIMINATOR
            || data[8] != VERSION
            || data[10] > 4
            || data[11] > 2
            || data[12] > ATTESTATION_REVOKED
            || data[14] as usize > EVIDENCE_URI_LEN
            || data[15] != 0
            || data[224..232] != [0; 8]
            || data[128 + data[14] as usize..224].iter().any(|b| *b != 0)
        {
            return None;
        }
        Some(Self {
            bump: data[9],
            link_kind: data[10],
            status: data[11],
            state: data[12],
            nonce: data[13],
            evidence_uri_len: data[14],
            commitment: read_address(data, 16),
            verifier: read_address(data, 48),
            evidence_hash: data[80..112].try_into().unwrap(),
            attested_slot: read_u64(data, 112),
            revoked_slot: read_u64(data, 120),
            evidence_uri: data[128..224].try_into().unwrap(),
        })
    }

    pub fn pack(&self, out: &mut [u8]) {
        out[..8].copy_from_slice(&ATTESTATION_DISCRIMINATOR);
        out[8] = VERSION;
        out[9] = self.bump;
        out[10] = self.link_kind;
        out[11] = self.status;
        out[12] = self.state;
        out[13] = self.nonce;
        out[14] = self.evidence_uri_len;
        out[15] = 0;
        out[16..48].copy_from_slice(self.commitment.as_array());
        out[48..80].copy_from_slice(self.verifier.as_array());
        out[80..112].copy_from_slice(&self.evidence_hash);
        out[112..120].copy_from_slice(&self.attested_slot.to_le_bytes());
        out[120..128].copy_from_slice(&self.revoked_slot.to_le_bytes());
        out[128..224].copy_from_slice(&self.evidence_uri);
        out[224..232].fill(0);
    }
}
