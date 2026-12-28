//! BPF Upgradeable Loader account decoding.

use crate::hash::{dual_hash, DualHash};
use crate::pubkey::{Pubkey, BPF_UPGRADEABLE_LOADER};
use serde::Serialize;
use thiserror::Error;

/// Program account state discriminant (`UpgradeableLoaderState::Program`).
pub const PROGRAM_STATE: u32 = 2;
/// ProgramData account state discriminant (`UpgradeableLoaderState::ProgramData`).
pub const PROGRAMDATA_STATE: u32 = 3;
/// Size of the ProgramData metadata header preceding the ELF bytes.
pub const PROGRAMDATA_HEADER_LEN: usize = 45;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LoaderError {
    #[error("account {0} was not found")]
    NotFound(Pubkey),
    #[error("account {account} is owned by {owner}, not the BPF Upgradeable Loader")]
    WrongOwner { account: Pubkey, owner: Pubkey },
    #[error("program account {account} has loader state {found}, expected Program (2)")]
    NotProgram { account: Pubkey, found: u32 },
    #[error("programdata account {account} has loader state {found}, expected ProgramData (3)")]
    NotProgramData { account: Pubkey, found: u32 },
    #[error("account {account} is too short: {len} bytes")]
    TooShort { account: Pubkey, len: usize },
    #[error("programdata account {account} has invalid upgrade authority option byte {value} at offset 12")]
    BadOption { account: Pubkey, value: u8 },
}

/// Upgrade authority of a ProgramData account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum UpgradeAuthority {
    /// Option byte 0: the program is immutable.
    Immutable,
    /// Option byte 1: the program can be upgraded by this authority.
    Upgradeable { authority: Pubkey },
}

impl UpgradeAuthority {
    pub fn is_immutable(&self) -> bool {
        matches!(self, UpgradeAuthority::Immutable)
    }

    pub fn authority(&self) -> Option<Pubkey> {
        match self {
            UpgradeAuthority::Immutable => None,
            UpgradeAuthority::Upgradeable { authority } => Some(*authority),
        }
    }
}

/// Reads the ProgramData address from a Program account.
pub fn decode_program_account(
    account: &Pubkey,
    owner: &Pubkey,
    data: &[u8],
) -> Result<Pubkey, LoaderError> {
    let loader = Pubkey::parse(BPF_UPGRADEABLE_LOADER).expect("loader id");
    if *owner != loader {
        return Err(LoaderError::WrongOwner {
            account: *account,
            owner: *owner,
        });
    }
    if data.len() < 36 {
        return Err(LoaderError::TooShort {
            account: *account,
            len: data.len(),
        });
    }
    let state = u32::from_le_bytes(data[0..4].try_into().unwrap());
    if state != PROGRAM_STATE {
        return Err(LoaderError::NotProgram {
            account: *account,
            found: state,
        });
    }
    Ok(Pubkey::from_slice(&data[4..36]).unwrap())
}

/// Decoded ProgramData header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramDataHeader {
    pub slot: u64,
    pub upgrade_authority: UpgradeAuthority,
    /// Raw option byte at offset 12.
    pub authority_option: u8,
    /// Raw bytes 13..45, which may hold a leftover key even when the option byte is 0.
    pub authority_bytes: Pubkey,
}

/// Decodes the ProgramData metadata header.
///
/// The upgrade authority is decided by the option byte at offset 12 alone:
/// `0` means immutable even if bytes `13..45` still contain a previous authority,
/// and `1` means upgradeable by the key in bytes `13..45`.
pub fn decode_programdata_header(
    account: &Pubkey,
    owner: &Pubkey,
    data: &[u8],
) -> Result<ProgramDataHeader, LoaderError> {
    let loader = Pubkey::parse(BPF_UPGRADEABLE_LOADER).expect("loader id");
    if *owner != loader {
        return Err(LoaderError::WrongOwner {
            account: *account,
            owner: *owner,
        });
    }
    if data.len() < PROGRAMDATA_HEADER_LEN {
        return Err(LoaderError::TooShort {
            account: *account,
            len: data.len(),
        });
    }
    let state = u32::from_le_bytes(data[0..4].try_into().unwrap());
    if state != PROGRAMDATA_STATE {
        return Err(LoaderError::NotProgramData {
            account: *account,
            found: state,
        });
    }
    let slot = u64::from_le_bytes(data[4..12].try_into().unwrap());
    let authority_bytes = Pubkey::from_slice(&data[13..45]).unwrap();
    let upgrade_authority = match data[12] {
        0 => UpgradeAuthority::Immutable,
        1 => UpgradeAuthority::Upgradeable {
            authority: authority_bytes,
        },
        value => {
            return Err(LoaderError::BadOption {
                account: *account,
                value,
            })
        }
    };
    Ok(ProgramDataHeader {
        slot,
        upgrade_authority,
        authority_option: data[12],
        authority_bytes,
    })
}

/// On-chain deployment facts for one upgradeable program.
#[derive(Debug, Clone, Serialize)]
pub struct ProgramDeployment {
    pub program: Pubkey,
    pub programdata: Pubkey,
    pub last_deploy_slot: u64,
    pub upgrade_authority: UpgradeAuthority,
    /// Raw option byte at offset 12 of the ProgramData account.
    pub authority_option_byte: u8,
    /// Present only when the option byte is 0 but bytes 13..45 are not all zero:
    /// a former authority left in the account, which grants no upgrade rights.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leftover_authority_bytes: Option<Pubkey>,
    pub programdata_len: usize,
    pub hashes: DualHash,
}

/// Builds deployment facts from fetched Program and ProgramData accounts.
pub fn decode_deployment(
    program: &Pubkey,
    program_owner: &Pubkey,
    program_data: &[u8],
    programdata_owner: &Pubkey,
    programdata: &[u8],
) -> Result<(Pubkey, ProgramDeployment), LoaderError> {
    let pd_address = decode_program_account(program, program_owner, program_data)?;
    let header = decode_programdata_header(&pd_address, programdata_owner, programdata)?;
    let elf = &programdata[PROGRAMDATA_HEADER_LEN..];
    let leftover = if header.authority_option == 0 && header.authority_bytes.0 != [0u8; 32] {
        Some(header.authority_bytes)
    } else {
        None
    };
    Ok((
        pd_address,
        ProgramDeployment {
            program: *program,
            programdata: pd_address,
            last_deploy_slot: header.slot,
            upgrade_authority: header.upgrade_authority,
            authority_option_byte: header.authority_option,
            leftover_authority_bytes: leftover,
            programdata_len: programdata.len(),
            hashes: dual_hash(elf),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loader() -> Pubkey {
        Pubkey::parse(BPF_UPGRADEABLE_LOADER).unwrap()
    }

    fn programdata(option: u8, authority: [u8; 32], elf: &[u8]) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&3u32.to_le_bytes());
        d.extend_from_slice(&123_456u64.to_le_bytes());
        d.push(option);
        d.extend_from_slice(&authority);
        d.extend_from_slice(elf);
        d
    }

    #[test]
    fn option_zero_with_leftover_authority_is_immutable() {
        let acct = Pubkey::new([7u8; 32]);
        let leftover = [9u8; 32];
        let d = programdata(0, leftover, b"elf");
        let h = decode_programdata_header(&acct, &loader(), &d).unwrap();
        assert_eq!(h.upgrade_authority, UpgradeAuthority::Immutable);
        assert_eq!(h.slot, 123_456);
        assert_eq!(h.authority_bytes, Pubkey::new(leftover));
    }

    #[test]
    fn option_one_is_upgradeable() {
        let acct = Pubkey::new([7u8; 32]);
        let auth = [3u8; 32];
        let d = programdata(1, auth, b"elf");
        let h = decode_programdata_header(&acct, &loader(), &d).unwrap();
        assert_eq!(
            h.upgrade_authority,
            UpgradeAuthority::Upgradeable {
                authority: Pubkey::new(auth)
            }
        );
    }

    #[test]
    fn deployment_records_leftover_bytes_and_hashes() {
        let program = Pubkey::new([1u8; 32]);
        let pd = Pubkey::new([2u8; 32]);
        let mut p = 2u32.to_le_bytes().to_vec();
        p.extend_from_slice(&pd.0);
        let mut elf = b"\x7fELF".to_vec();
        elf.extend_from_slice(&[0, 0, 0]);
        let d = programdata(0, [5u8; 32], &elf);
        let (addr, dep) = decode_deployment(&program, &loader(), &p, &loader(), &d).unwrap();
        assert_eq!(addr, pd);
        assert_eq!(dep.leftover_authority_bytes, Some(Pubkey::new([5u8; 32])));
        assert_eq!(dep.hashes.padded_len, elf.len());
        assert_eq!(dep.hashes.stripped_len, 4);
    }

    #[test]
    fn rejects_wrong_states_and_owners() {
        let program = Pubkey::new([1u8; 32]);
        let mut p = 3u32.to_le_bytes().to_vec();
        p.extend_from_slice(&[2u8; 32]);
        assert!(matches!(
            decode_program_account(&program, &loader(), &p),
            Err(LoaderError::NotProgram { found: 3, .. })
        ));
        assert!(matches!(
            decode_program_account(&program, &Pubkey::new([0u8; 32]), &p),
            Err(LoaderError::WrongOwner { .. })
        ));
        let d = programdata(2, [0u8; 32], b"");
        assert!(matches!(
            decode_programdata_header(&program, &loader(), &d),
            Err(LoaderError::BadOption { value: 2, .. })
        ));
        assert!(matches!(
            decode_programdata_header(&program, &loader(), &d[..20]),
            Err(LoaderError::TooShort { .. })
        ));
    }
}
