//! SPL Token and Token-2022 mint decoding (including Token-2022 TLV extensions
//! and active authority classification), and Metaplex Token Metadata decoding.

use crate::pubkey::{Pubkey, METAPLEX_METADATA, SPL_TOKEN, TOKEN_2022};
use serde::Serialize;
use thiserror::Error;

/// Size of the base SPL Mint layout.
pub const MINT_LEN: usize = 82;

/// Size of a base SPL Token Account; Token-2022 mints with extensions are padded
/// to this length followed by an AccountType byte and TLV entries.
pub const ACCOUNT_LEN: usize = 165;

/// Offset of the Token-2022 AccountType byte (1 = Mint, 2 = Account).
pub const ACCOUNT_TYPE_OFFSET: usize = 165;

/// Start offset of the Token-2022 TLV extension stream.
pub const TLV_START: usize = 166;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MintError {
    #[error("mint {account} is owned by {owner}, not SPL Token or Token-2022")]
    WrongOwner { account: Pubkey, owner: Pubkey },
    #[error("mint {account} is too short: {len} bytes, expected at least {MINT_LEN}")]
    TooShort { account: Pubkey, len: usize },
    #[error("mint {account} has invalid {field} option {value}")]
    BadOption {
        account: Pubkey,
        field: &'static str,
        value: u32,
    },
    #[error(
        "metadata account {account} is owned by {owner}, not the Metaplex Token Metadata program"
    )]
    MetadataWrongOwner { account: Pubkey, owner: Pubkey },
    #[error("metadata account {account} is truncated or malformed: {reason}")]
    MetadataMalformed { account: Pubkey, reason: String },
}

/// Token program that owns a mint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum TokenProgram {
    #[serde(rename = "spl-token")]
    SplToken,
    #[serde(rename = "token-2022")]
    Token2022,
}

/// An optional authority on a mint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum MintAuthority {
    /// The authority is set and can still act.
    Active { authority: Pubkey },
    /// The authority has been revoked (or was never set).
    Revoked,
}

/// Whether an active authority public key lies on the Ed25519 curve or is an
/// off-curve address (PDA / multisig / smart account).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityKeyKind {
    OnCurveEd25519,
    OffCurvePda,
}

impl AuthorityKeyKind {
    pub fn classify(key: &Pubkey) -> Self {
        if key.is_on_curve() {
            AuthorityKeyKind::OnCurveEd25519
        } else {
            AuthorityKeyKind::OffCurvePda
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            AuthorityKeyKind::OnCurveEd25519 => "On-curve Ed25519",
            AuthorityKeyKind::OffCurvePda => "Off-curve (PDA / multisig)",
        }
    }
}

impl MintAuthority {
    pub fn is_active(&self) -> bool {
        matches!(self, MintAuthority::Active { .. })
    }

    pub fn authority(&self) -> Option<&Pubkey> {
        match self {
            MintAuthority::Active { authority } => Some(authority),
            MintAuthority::Revoked => None,
        }
    }

    pub fn key_kind(&self) -> Option<AuthorityKeyKind> {
        self.authority().map(AuthorityKeyKind::classify)
    }
}

/// An active authority discovered on a mint or one of its Token-2022 extensions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExtensionAuthority {
    pub role: String,
    pub source: String,
    pub authority: Pubkey,
    pub key_kind: AuthorityKeyKind,
}

/// A decoded Token-2022 TLV extension entry on a mint account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Token2022Extension {
    pub type_id: u16,
    pub name: String,
    pub length: usize,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub authorities: Vec<ExtensionAuthority>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Decoded mint.
#[derive(Debug, Clone, Serialize)]
pub struct MintInfo {
    pub mint: Pubkey,
    pub token_program: TokenProgram,
    pub mint_authority: MintAuthority,
    pub supply: u64,
    pub decimals: u8,
    pub is_initialized: bool,
    pub freeze_authority: MintAuthority,
    /// Token-2022 extension bytes present after the base mint and account-type byte.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension_bytes: Option<usize>,
    /// Decoded Token-2022 TLV extensions (empty for SPL Token mints or extensionless mints).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<Token2022Extension>,
    /// All active authorities across the base mint and decoded Token-2022 extensions.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub active_authorities: Vec<ExtensionAuthority>,
}

fn read_authority(
    account: &Pubkey,
    data: &[u8],
    offset: usize,
    field: &'static str,
) -> Result<MintAuthority, MintError> {
    let option = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap());
    match option {
        0 => Ok(MintAuthority::Revoked),
        1 => Ok(MintAuthority::Active {
            authority: Pubkey::from_slice(&data[offset + 4..offset + 36]).unwrap(),
        }),
        value => Err(MintError::BadOption {
            account: *account,
            field,
            value,
        }),
    }
}

/// Optional non-zero 32-byte key used by Token-2022 extensions (all-zero = unset).
fn optional_nonzero_pubkey(data: &[u8], offset: usize) -> Option<Pubkey> {
    if offset + 32 > data.len() {
        return None;
    }
    let slice = &data[offset..offset + 32];
    if slice.iter().all(|&b| b == 0) {
        None
    } else {
        Pubkey::from_slice(slice)
    }
}

/// Maps a Token-2022 TLV extension type id to its canonical name.
pub fn extension_type_name(type_id: u16) -> String {
    match type_id {
        0 => "Uninitialized".into(),
        1 => "TransferFeeConfig".into(),
        2 => "TransferFeeAmount".into(),
        3 => "MintCloseAuthority".into(),
        4 => "ConfidentialTransferMint".into(),
        5 => "ConfidentialTransferAccount".into(),
        6 => "DefaultAccountState".into(),
        7 => "ImmutableOwner".into(),
        8 => "MemoTransfer".into(),
        9 => "NonTransferable".into(),
        10 => "InterestBearingConfig".into(),
        11 => "CpiGuard".into(),
        12 => "PermanentDelegate".into(),
        13 => "NonTransferableAccount".into(),
        14 => "TransferHook".into(),
        15 => "TransferHookAccount".into(),
        16 => "ConfidentialTransferFeeConfig".into(),
        17 => "ConfidentialTransferFeeAmount".into(),
        18 => "MetadataPointer".into(),
        19 => "TokenMetadata".into(),
        20 => "GroupPointer".into(),
        21 => "TokenGroup".into(),
        22 => "GroupMemberPointer".into(),
        23 => "TokenGroupMember".into(),
        24 => "ConfidentialMintBurn".into(),
        25 => "ScaledUiAmountConfig".into(),
        26 => "PausableConfig".into(),
        27 => "PausableAccount".into(),
        28 => "PermissionedBurn".into(),
        other => format!("Unknown({other})"),
    }
}

fn push_auth(
    out: &mut Vec<ExtensionAuthority>,
    role: &str,
    source: &str,
    key: Option<Pubkey>,
) {
    if let Some(authority) = key {
        out.push(ExtensionAuthority {
            role: role.to_string(),
            source: source.to_string(),
            key_kind: AuthorityKeyKind::classify(&authority),
            authority,
        });
    }
}

fn decode_extension_body(type_id: u16, name: &str, v: &[u8]) -> (Vec<ExtensionAuthority>, Option<String>) {
    let mut auths = Vec::new();
    let detail = match type_id {
        1 => {
            // TransferFeeConfig
            if v.len() >= 108 {
                push_auth(&mut auths, "Transfer fee config authority", name, optional_nonzero_pubkey(v, 0));
                push_auth(&mut auths, "Transfer fee withdraw authority", name, optional_nonzero_pubkey(v, 32));
                let bps = u16::from_le_bytes(v[106..108].try_into().unwrap());
                Some(format!("fee={bps} bps"))
            } else {
                None
            }
        }
        3 => {
            // MintCloseAuthority
            push_auth(&mut auths, "Mint close authority", name, optional_nonzero_pubkey(v, 0));
            None
        }
        4 => {
            // ConfidentialTransferMint
            if v.len() >= 65 {
                push_auth(&mut auths, "Confidential transfer authority", name, optional_nonzero_pubkey(v, 0));
                let auto_approve = v[32] != 0;
                let has_auditor = v[33..65].iter().any(|&b| b != 0);
                Some(format!("auto_approve={auto_approve}, auditor={has_auditor}"))
            } else {
                None
            }
        }
        6 => {
            // DefaultAccountState
            v.first().map(|&b| {
                let state = match b {
                    0 => "Uninitialized",
                    1 => "Initialized",
                    2 => "Frozen",
                    _ => "Unknown",
                };
                format!("default_state={state}")
            })
        }
        10 => {
            // InterestBearingConfig
            if v.len() >= 52 {
                push_auth(&mut auths, "Interest rate authority", name, optional_nonzero_pubkey(v, 0));
                let current_rate = i16::from_le_bytes(v[50..52].try_into().unwrap());
                Some(format!("current_rate={current_rate} bps"))
            } else {
                None
            }
        }
        12 => {
            // PermanentDelegate
            push_auth(&mut auths, "Permanent delegate", name, optional_nonzero_pubkey(v, 0));
            None
        }
        14 => {
            // TransferHook
            if v.len() >= 64 {
                push_auth(&mut auths, "Transfer hook authority", name, optional_nonzero_pubkey(v, 0));
                optional_nonzero_pubkey(v, 32).map(|p| format!("program={p}"))
            } else {
                None
            }
        }
        16 => {
            // ConfidentialTransferFeeConfig
            if v.len() >= 65 {
                push_auth(&mut auths, "Confidential transfer fee authority", name, optional_nonzero_pubkey(v, 0));
                let harvest = v[64] != 0;
                Some(format!("harvest_to_mint={harvest}"))
            } else {
                None
            }
        }
        18 => {
            // MetadataPointer
            if v.len() >= 64 {
                push_auth(&mut auths, "Metadata pointer authority", name, optional_nonzero_pubkey(v, 0));
                optional_nonzero_pubkey(v, 32).map(|p| format!("metadata={p}"))
            } else {
                None
            }
        }
        19 => {
            // TokenMetadata
            if v.len() >= 64 {
                push_auth(&mut auths, "Metadata update authority", name, optional_nonzero_pubkey(v, 0));
                let mut c = Cursor { data: v, pos: 64 };
                if let (Ok(tok_name), Ok(symbol), Ok(uri)) = (c.string(), c.string(), c.string()) {
                    Some(format!("{tok_name} ({symbol}) {uri}").trim().to_string())
                } else {
                    None
                }
            } else {
                None
            }
        }
        20 => {
            // GroupPointer
            if v.len() >= 64 {
                push_auth(&mut auths, "Group pointer authority", name, optional_nonzero_pubkey(v, 0));
                optional_nonzero_pubkey(v, 32).map(|p| format!("group={p}"))
            } else {
                None
            }
        }
        21 => {
            // TokenGroup
            push_auth(&mut auths, "Token group update authority", name, optional_nonzero_pubkey(v, 0));
            None
        }
        22 => {
            // GroupMemberPointer
            if v.len() >= 64 {
                push_auth(&mut auths, "Group member pointer authority", name, optional_nonzero_pubkey(v, 0));
                optional_nonzero_pubkey(v, 32).map(|p| format!("member={p}"))
            } else {
                None
            }
        }
        25 => {
            // ScaledUiAmountConfig
            if v.len() >= 56 {
                push_auth(&mut auths, "Scaled UI amount authority", name, optional_nonzero_pubkey(v, 0));
                let mult = f64::from_le_bytes(v[32..40].try_into().unwrap());
                Some(format!("multiplier={mult}"))
            } else {
                None
            }
        }
        26 => {
            // PausableConfig
            if v.len() >= 33 {
                push_auth(&mut auths, "Pause authority", name, optional_nonzero_pubkey(v, 0));
                Some(format!("paused={}", v[32] != 0))
            } else {
                None
            }
        }
        28 => {
            // PermissionedBurn
            push_auth(&mut auths, "Permissioned burn authority", name, optional_nonzero_pubkey(v, 0));
            None
        }
        _ => None,
    };
    (auths, detail)
}

/// Parses Token-2022 TLV extensions from a mint account buffer.
/// Expects AccountType == 1 (Mint) at offset 165 and TLV entries starting at offset 166.
pub fn parse_tlv_extensions(data: &[u8]) -> Vec<Token2022Extension> {
    if data.len() <= ACCOUNT_LEN || data[ACCOUNT_TYPE_OFFSET] != 1 {
        return Vec::new();
    }
    let mut extensions = Vec::new();
    let mut o = TLV_START;
    while o + 4 <= data.len() {
        let type_id = u16::from_le_bytes([data[o], data[o + 1]]);
        let len = u16::from_le_bytes([data[o + 2], data[o + 3]]) as usize;
        if type_id == 0 {
            break;
        }
        let name = extension_type_name(type_id);
        if o + 4 + len > data.len() {
            extensions.push(Token2022Extension {
                type_id,
                name,
                length: len,
                truncated: true,
                authorities: Vec::new(),
                detail: None,
            });
            break;
        }
        let value = &data[o + 4..o + 4 + len];
        let (authorities, detail) = decode_extension_body(type_id, &name, value);
        extensions.push(Token2022Extension {
            type_id,
            name,
            length: len,
            truncated: false,
            authorities,
            detail,
        });
        o += 4 + len;
    }
    extensions
}

/// Decodes the base SPL Mint layout, shared by SPL Token and Token-2022,
/// plus Token-2022 TLV extensions and active authority classification when present.
pub fn decode_mint(account: &Pubkey, owner: &Pubkey, data: &[u8]) -> Result<MintInfo, MintError> {
    let spl = Pubkey::parse(SPL_TOKEN).unwrap();
    let t22 = Pubkey::parse(TOKEN_2022).unwrap();
    let token_program = if *owner == spl {
        TokenProgram::SplToken
    } else if *owner == t22 {
        TokenProgram::Token2022
    } else {
        return Err(MintError::WrongOwner {
            account: *account,
            owner: *owner,
        });
    };
    if data.len() < MINT_LEN {
        return Err(MintError::TooShort {
            account: *account,
            len: data.len(),
        });
    }
    let mint_authority = read_authority(account, data, 0, "mint_authority")?;
    let freeze_authority = read_authority(account, data, 46, "freeze_authority")?;
    let extension_bytes = if token_program == TokenProgram::Token2022 && data.len() > MINT_LEN {
        Some(data.len() - MINT_LEN)
    } else {
        None
    };
    let extensions = if token_program == TokenProgram::Token2022 {
        parse_tlv_extensions(data)
    } else {
        Vec::new()
    };

    let mut active_authorities = Vec::new();
    push_auth(&mut active_authorities, "Mint authority", "mint", mint_authority.authority().copied());
    push_auth(&mut active_authorities, "Freeze authority", "mint", freeze_authority.authority().copied());
    for ext in &extensions {
        active_authorities.extend(ext.authorities.iter().cloned());
    }

    Ok(MintInfo {
        mint: *account,
        token_program,
        mint_authority,
        supply: u64::from_le_bytes(data[36..44].try_into().unwrap()),
        decimals: data[44],
        is_initialized: data[45] != 0,
        freeze_authority,
        extension_bytes,
        extensions,
        active_authorities,
    })
}

/// Decoded Metaplex Token Metadata.
#[derive(Debug, Clone, Serialize)]
pub struct MetadataInfo {
    pub address: Pubkey,
    pub update_authority: Pubkey,
    pub mint: Pubkey,
    pub name: String,
    pub symbol: String,
    pub uri: String,
    pub seller_fee_basis_points: u16,
    pub primary_sale_happened: bool,
    pub is_mutable: bool,
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.pos + n > self.data.len() {
            return Err(format!("unexpected end at byte {}", self.pos));
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn string(&mut self) -> Result<String, String> {
        let len = self.u32()? as usize;
        let bytes = self.take(len)?;
        Ok(String::from_utf8_lossy(bytes)
            .trim_end_matches('\0')
            .to_string())
    }
}

/// Decodes a Metaplex Token Metadata account (Borsh layout).
pub fn decode_metadata(
    account: &Pubkey,
    owner: &Pubkey,
    data: &[u8],
) -> Result<MetadataInfo, MintError> {
    let meta_program = Pubkey::parse(METAPLEX_METADATA).unwrap();
    if *owner != meta_program {
        return Err(MintError::MetadataWrongOwner {
            account: *account,
            owner: *owner,
        });
    }
    let malformed = |reason: String| MintError::MetadataMalformed {
        account: *account,
        reason,
    };
    let mut c = Cursor { data, pos: 0 };
    let key = c.u8().map_err(malformed)?;
    if key != 4 {
        return Err(malformed(format!(
            "account key {key}, expected MetadataV1 (4)"
        )));
    }
    let update_authority = Pubkey::from_slice(c.take(32).map_err(malformed)?).unwrap();
    let mint = Pubkey::from_slice(c.take(32).map_err(malformed)?).unwrap();
    let name = c.string().map_err(malformed)?;
    let symbol = c.string().map_err(malformed)?;
    let uri = c.string().map_err(malformed)?;
    let seller_fee_basis_points =
        u16::from_le_bytes(c.take(2).map_err(malformed)?.try_into().unwrap());
    match c.u8().map_err(malformed)? {
        0 => {}
        1 => {
            let n = c.u32().map_err(malformed)? as usize;
            c.take(
                n.checked_mul(34)
                    .ok_or_else(|| malformed("creator count overflow".into()))?,
            )
            .map_err(malformed)?;
        }
        other => return Err(malformed(format!("invalid creators option {other}"))),
    }
    let primary_sale_happened = c.u8().map_err(malformed)? != 0;
    let is_mutable = c.u8().map_err(malformed)? != 0;
    Ok(MetadataInfo {
        address: *account,
        update_authority,
        mint,
        name,
        symbol,
        uri,
        seller_fee_basis_points,
        primary_sale_happened,
        is_mutable,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mint_bytes(mint_auth: Option<[u8; 32]>, freeze_auth: Option<[u8; 32]>) -> Vec<u8> {
        let mut d = vec![0u8; MINT_LEN];
        if let Some(a) = mint_auth {
            d[0..4].copy_from_slice(&1u32.to_le_bytes());
            d[4..36].copy_from_slice(&a);
        }
        d[36..44].copy_from_slice(&1_000_000_000u64.to_le_bytes());
        d[44] = 9;
        d[45] = 1;
        if let Some(a) = freeze_auth {
            d[46..50].copy_from_slice(&1u32.to_le_bytes());
            d[50..82].copy_from_slice(&a);
        }
        d
    }

    fn push_tlv(buf: &mut Vec<u8>, type_id: u16, value: &[u8]) {
        buf.extend_from_slice(&type_id.to_le_bytes());
        buf.extend_from_slice(&(value.len() as u16).to_le_bytes());
        buf.extend_from_slice(value);
    }

    #[test]
    fn mint_revoked_authorities() {
        let acct = Pubkey::new([1u8; 32]);
        let owner = Pubkey::parse(SPL_TOKEN).unwrap();
        let m = decode_mint(&acct, &owner, &mint_bytes(None, None)).unwrap();
        assert_eq!(m.token_program, TokenProgram::SplToken);
        assert_eq!(m.mint_authority, MintAuthority::Revoked);
        assert_eq!(m.freeze_authority, MintAuthority::Revoked);
        assert_eq!(m.supply, 1_000_000_000);
        assert_eq!(m.decimals, 9);
        assert!(m.is_initialized);
        assert!(m.extensions.is_empty());
        assert!(m.active_authorities.is_empty());
    }

    #[test]
    fn mint_active_authorities() {
        let acct = Pubkey::new([1u8; 32]);
        let owner = Pubkey::parse(TOKEN_2022).unwrap();
        let m = decode_mint(&acct, &owner, &mint_bytes(Some([9u8; 32]), Some([8u8; 32]))).unwrap();
        assert_eq!(m.token_program, TokenProgram::Token2022);
        assert_eq!(
            m.mint_authority,
            MintAuthority::Active {
                authority: Pubkey::new([9u8; 32])
            }
        );
        assert_eq!(
            m.freeze_authority,
            MintAuthority::Active {
                authority: Pubkey::new([8u8; 32])
            }
        );
        assert_eq!(m.active_authorities.len(), 2);
    }

    #[test]
    fn mint_wrong_owner_rejected() {
        let acct = Pubkey::new([1u8; 32]);
        assert!(matches!(
            decode_mint(&acct, &Pubkey::new([2u8; 32]), &mint_bytes(None, None)),
            Err(MintError::WrongOwner { .. })
        ));
    }

    #[test]
    fn token2022_extension_type_names_match_spl_token_2022() {
        let acct = Pubkey::new([1u8; 32]);
        let owner = Pubkey::parse(TOKEN_2022).unwrap();
        // TokenGroup (type 21, 72 bytes) and ConfidentialMintBurn (type 24).
        for (type_id, len, name) in [(21u16, 72usize, "TokenGroup"), (24, 132, "ConfidentialMintBurn")] {
            let mut buf = mint_bytes(None, None);
            buf.resize(ACCOUNT_LEN, 0);
            buf.push(1); // AccountType::Mint
            push_tlv(&mut buf, type_id, &vec![0u8; len]);
            let info = decode_mint(&acct, &owner, &buf).unwrap();
            assert_eq!(info.extensions.len(), 1);
            assert_eq!(info.extensions[0].type_id, type_id);
            assert_eq!(info.extensions[0].name, name);
        }
    }

    #[test]
    fn token2022_tlv_extensions_and_authorities_decoded() {
        let acct = Pubkey::new([1u8; 32]);
        let owner = Pubkey::parse(TOKEN_2022).unwrap();
        let mut buf = mint_bytes(Some([10u8; 32]), None);
        buf.resize(ACCOUNT_LEN, 0);
        buf.push(1); // AccountType::Mint

        // MintCloseAuthority (type 3)
        let close_auth = Pubkey::new([21u8; 32]);
        push_tlv(&mut buf, 3, close_auth.as_bytes());

        // PermanentDelegate (type 12)
        let perm_del = Pubkey::new([22u8; 32]);
        push_tlv(&mut buf, 12, perm_del.as_bytes());

        // TransferFeeConfig (type 1, 108 bytes)
        let mut fee = vec![0u8; 108];
        fee[0..32].copy_from_slice(&[23u8; 32]);
        fee[32..64].copy_from_slice(&[24u8; 32]);
        fee[106..108].copy_from_slice(&50u16.to_le_bytes()); // 50 bps
        push_tlv(&mut buf, 1, &fee);

        // ConfidentialTransferMint (type 4, 65 bytes)
        let mut conf = vec![0u8; 65];
        conf[0..32].copy_from_slice(&[25u8; 32]);
        conf[32] = 1; // auto_approve
        conf[33] = 7; // non-zero auditor
        push_tlv(&mut buf, 4, &conf);

        // MetadataPointer (type 18, 64 bytes)
        let mut mp = vec![0u8; 64];
        mp[0..32].copy_from_slice(&[26u8; 32]);
        mp[32..64].copy_from_slice(&[27u8; 32]);
        push_tlv(&mut buf, 18, &mp);

        // PausableConfig (type 26, 33 bytes)
        let mut pause = vec![0u8; 33];
        pause[0..32].copy_from_slice(&[28u8; 32]);
        pause[32] = 1;
        push_tlv(&mut buf, 26, &pause);

        let info = decode_mint(&acct, &owner, &buf).unwrap();
        assert_eq!(info.extensions.len(), 6);
        assert_eq!(info.extensions[0].name, "MintCloseAuthority");
        assert_eq!(info.extensions[1].name, "PermanentDelegate");
        assert_eq!(info.extensions[2].name, "TransferFeeConfig");
        assert_eq!(info.extensions[2].detail.as_deref(), Some("fee=50 bps"));
        assert_eq!(info.extensions[3].name, "ConfidentialTransferMint");
        assert_eq!(
            info.extensions[3].detail.as_deref(),
            Some("auto_approve=true, auditor=true")
        );
        assert_eq!(info.extensions[4].name, "MetadataPointer");
        assert_eq!(info.extensions[5].name, "PausableConfig");
        assert_eq!(info.extensions[5].detail.as_deref(), Some("paused=true"));

        // 1 base mint authority + 7 extension authorities = 8 total.
        assert_eq!(info.active_authorities.len(), 8);
        assert!(info
            .active_authorities
            .iter()
            .any(|a| a.role == "Permanent delegate" && a.authority == perm_del));
        assert!(info
            .active_authorities
            .iter()
            .any(|a| a.role == "Mint close authority" && a.authority == close_auth));
    }

    #[test]
    fn token2022_pyusd_mainnet_fixture_decodes_all_extensions() {
        let fixture = include_bytes!("../../../tests/fixtures/pyusd-mint.bin");
        let acct = Pubkey::parse("2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo").unwrap();
        let owner = Pubkey::parse(TOKEN_2022).unwrap();
        let info = decode_mint(&acct, &owner, fixture).unwrap();
        assert_eq!(info.token_program, TokenProgram::Token2022);
        assert_eq!(info.decimals, 6);
        assert!(
            info.extensions.len() >= 5,
            "expected PYUSD Token-2022 extensions, got {:?}",
            info.extensions
        );
        assert!(info
            .extensions
            .iter()
            .any(|e| e.name == "PermanentDelegate"));
        assert!(info
            .extensions
            .iter()
            .any(|e| e.name == "MetadataPointer"));
        assert!(info.extensions.iter().any(|e| e.name == "TokenMetadata"));
        assert!(info.active_authorities.len() >= 5);
    }

    fn push_str(d: &mut Vec<u8>, s: &str, pad: usize) {
        d.extend_from_slice(&((s.len() + pad) as u32).to_le_bytes());
        d.extend_from_slice(s.as_bytes());
        d.extend(std::iter::repeat_n(0u8, pad));
    }

    fn metadata_bytes(creators: bool, mutable: bool) -> Vec<u8> {
        let mut d = vec![4u8];
        d.extend_from_slice(&[11u8; 32]);
        d.extend_from_slice(&[12u8; 32]);
        push_str(&mut d, "Example", 3);
        push_str(&mut d, "EX", 0);
        push_str(&mut d, "https://example.com/m.json", 0);
        d.extend_from_slice(&250u16.to_le_bytes());
        if creators {
            d.push(1);
            d.extend_from_slice(&2u32.to_le_bytes());
            d.extend_from_slice(&[0u8; 68]);
        } else {
            d.push(0);
        }
        d.push(1);
        d.push(mutable as u8);
        d
    }

    #[test]
    fn metadata_mutability_and_update_authority() {
        let acct = Pubkey::new([3u8; 32]);
        let owner = Pubkey::parse(METAPLEX_METADATA).unwrap();
        let m = decode_metadata(&acct, &owner, &metadata_bytes(true, true)).unwrap();
        assert_eq!(m.update_authority, Pubkey::new([11u8; 32]));
        assert_eq!(m.mint, Pubkey::new([12u8; 32]));
        assert_eq!(m.name, "Example");
        assert_eq!(m.symbol, "EX");
        assert!(m.is_mutable);
        assert!(m.primary_sale_happened);
        assert_eq!(m.seller_fee_basis_points, 250);
        let m = decode_metadata(&acct, &owner, &metadata_bytes(false, false)).unwrap();
        assert!(!m.is_mutable);
    }

    #[test]
    fn metadata_truncated_is_error() {
        let acct = Pubkey::new([3u8; 32]);
        let owner = Pubkey::parse(METAPLEX_METADATA).unwrap();
        let d = metadata_bytes(true, true);
        assert!(decode_metadata(&acct, &owner, &d[..d.len() - 1]).is_err());
    }
}
