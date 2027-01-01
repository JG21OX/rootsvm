//! Instruction handlers.

use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    sysvars::{clock::Clock, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::CreateAccountAllowPrefund;

use crate::{
    error::RegistryError,
    instruction::{unpack_revoke, AttestData, CommitData, MAX_EVIDENCE_URI_LEN},
    state::{
        decode_programdata_header, loader_state, program_programdata_address, Attestation,
        Commitment, UpgradeAuthority, ATTESTATION_ACTIVE, ATTESTATION_LEN, ATTESTATION_REVOKED,
        ATTESTATION_SEED, COMMITMENT_LEN, COMMITMENT_SEED, FLAG_TARGET_FROZEN,
        LOADER_PROGRAMDATA_STATE, LOADER_PROGRAM_STATE, PROGRAMDATA_HEADER_LEN,
        PROGRAM_ACCOUNT_LEN,
    },
    LOADER_ID, SYSTEM_PROGRAM_ID,
};

fn expect_signer(account: &AccountView) -> ProgramResult {
    if account.is_signer() {
        Ok(())
    } else {
        Err(ProgramError::MissingRequiredSignature)
    }
}

fn expect_writable(account: &AccountView) -> ProgramResult {
    if account.is_writable() {
        Ok(())
    } else {
        Err(ProgramError::InvalidArgument)
    }
}

/// Checks that `account` is the canonical PDA for `seeds` and returns the bump.
fn expect_canonical_pda(
    account: &AccountView,
    seeds: &[&[u8]],
    program_id: &Address,
) -> Result<u8, ProgramError> {
    let (expected, bump) = Address::find_program_address(seeds, program_id);
    if account.address() != &expected {
        return Err(RegistryError::InvalidPda.into());
    }
    Ok(bump)
}

/// Checks that `account` is the canonical PDA for `seeds` and that the stored
/// bump is the canonical bump.
fn expect_stored_pda(
    account: &AccountView,
    seeds: &[&[u8]],
    stored_bump: u8,
    program_id: &Address,
) -> ProgramResult {
    if expect_canonical_pda(account, seeds, program_id)? != stored_bump {
        return Err(RegistryError::InvalidPda.into());
    }
    Ok(())
}

/// Creates a registry PDA, allowing it to hold lamports sent to it beforehand.
fn create_pda(
    pda: &mut AccountView,
    payer: &AccountView,
    space: usize,
    seeds: &[Seed],
    program_id: &Address,
) -> ProgramResult {
    if !pda.owned_by(&SYSTEM_PROGRAM_ID) || !pda.is_data_empty() {
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    CreateAccountAllowPrefund::with_minimum_balance(payer, pda, space as u64, program_id, None)?
        .invoke_signed(&[Signer::from(seeds)])
}

/// Commit (tag 0).
///
/// Accounts: payer (signer, writable), authority (signer if the target is
/// upgradeable), target program, target ProgramData, commitment (writable),
/// system program.
pub fn commit(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let args = CommitData::unpack(data)?;
    let [payer, authority, target, programdata, commitment, system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };

    expect_signer(payer)?;
    expect_writable(payer)?;
    expect_writable(commitment)?;
    if system_program.address() != &SYSTEM_PROGRAM_ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    if args.bytecode_hash == [0; 32] {
        return Err(RegistryError::ZeroBytecodeHash.into());
    }

    // Target program account.
    if !target.owned_by(&LOADER_ID) || !target.executable() {
        return Err(RegistryError::InvalidTarget.into());
    }
    let target_programdata = {
        let data = target.try_borrow()?;
        if data.len() < PROGRAM_ACCOUNT_LEN || loader_state(&data) != LOADER_PROGRAM_STATE {
            return Err(RegistryError::InvalidTarget.into());
        }
        program_programdata_address(&data)
    };
    if programdata.address() != &target_programdata {
        return Err(RegistryError::ProgramDataMismatch.into());
    }
    let (loader_pda, _) = Address::find_program_address(&[target.address().as_ref()], &LOADER_ID);
    if programdata.address() != &loader_pda {
        return Err(RegistryError::ProgramDataMismatch.into());
    }

    // ProgramData account.
    if !programdata.owned_by(&LOADER_ID) {
        return Err(RegistryError::InvalidTarget.into());
    }
    let (deploy_slot, committer, flags, programdata_len) = {
        let data = programdata.try_borrow()?;
        if data.len() < PROGRAMDATA_HEADER_LEN || loader_state(&data) != LOADER_PROGRAMDATA_STATE {
            return Err(RegistryError::InvalidTarget.into());
        }
        let header = decode_programdata_header(&data).ok_or(RegistryError::InvalidTarget)?;
        let programdata_len =
            u32::try_from(data.len()).map_err(|_| ProgramError::InvalidAccountData)?;
        let (committer, flags) = match header.upgrade_authority {
            UpgradeAuthority::Upgradeable(upgrade_authority) => {
                if !authority.is_signer() || authority.address() != &upgrade_authority {
                    return Err(RegistryError::InvalidUpgradeAuthority.into());
                }
                (upgrade_authority, 0)
            }
            UpgradeAuthority::Frozen => (*payer.address(), FLAG_TARGET_FROZEN),
        };
        (header.deploy_slot, committer, flags, programdata_len)
    };

    let bump = expect_canonical_pda(
        commitment,
        &[
            COMMITMENT_SEED,
            target.address().as_ref(),
            &args.bytecode_hash,
        ],
        program_id,
    )?;
    let bump_seed = [bump];
    create_pda(
        commitment,
        payer,
        COMMITMENT_LEN,
        &[
            Seed::from(COMMITMENT_SEED),
            Seed::from(target.address().as_ref()),
            Seed::from(&args.bytecode_hash),
            Seed::from(&bump_seed),
        ],
        program_id,
    )?;

    let record = Commitment {
        bump,
        flags,
        hash_kind: args.hash_kind,
        target_program: *target.address(),
        target_programdata,
        bytecode_hash: args.bytecode_hash,
        committer,
        deploy_slot,
        commit_slot: Clock::get()?.slot,
        programdata_len,
    };
    record.pack(&mut commitment.try_borrow_mut()?);
    Ok(())
}

fn valid_evidence_uri(uri: &[u8]) -> bool {
    core::str::from_utf8(uri).is_ok()
        && (uri.starts_with(b"https://")
            || uri.starts_with(b"ipfs://")
            || uri.starts_with(b"ar://"))
}

/// Attest (tag 1).
///
/// Accounts: verifier (signer, writable), commitment, attestation (writable),
/// system program.
pub fn attest(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let args = AttestData::unpack(data)?;
    let [verifier, commitment, attestation, system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };

    expect_signer(verifier)?;
    expect_writable(verifier)?;
    expect_writable(attestation)?;
    if system_program.address() != &SYSTEM_PROGRAM_ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    if !args.evidence_uri.is_empty() && !valid_evidence_uri(args.evidence_uri) {
        return Err(RegistryError::InvalidEvidenceUri.into());
    }
    if args.evidence_uri.is_empty() && args.evidence_hash == [0; 32] {
        return Err(RegistryError::MissingEvidence.into());
    }

    if !commitment.owned_by(program_id) {
        return Err(ProgramError::InvalidAccountOwner);
    }
    {
        let data = commitment.try_borrow()?;
        if data.len() != COMMITMENT_LEN {
            return Err(ProgramError::InvalidAccountData);
        }
        let record = Commitment::unpack(&data).ok_or(ProgramError::InvalidAccountData)?;
        expect_stored_pda(
            commitment,
            &[
                COMMITMENT_SEED,
                record.target_program.as_ref(),
                &record.bytecode_hash,
            ],
            record.bump,
            program_id,
        )?;
    }

    let link_kind = [args.link_kind];
    let nonce = [args.nonce];
    let seeds: [&[u8]; 5] = [
        ATTESTATION_SEED,
        commitment.address().as_ref(),
        verifier.address().as_ref(),
        &link_kind,
        &nonce,
    ];
    let bump = expect_canonical_pda(attestation, &seeds, program_id)?;
    let bump_seed = [bump];
    create_pda(
        attestation,
        verifier,
        ATTESTATION_LEN,
        &[
            Seed::from(ATTESTATION_SEED),
            Seed::from(commitment.address().as_ref()),
            Seed::from(verifier.address().as_ref()),
            Seed::from(&link_kind),
            Seed::from(&nonce),
            Seed::from(&bump_seed),
        ],
        program_id,
    )?;

    let mut evidence_uri = [0; MAX_EVIDENCE_URI_LEN];
    evidence_uri[..args.evidence_uri.len()].copy_from_slice(args.evidence_uri);
    let record = Attestation {
        bump,
        link_kind: args.link_kind,
        status: args.status,
        state: ATTESTATION_ACTIVE,
        nonce: args.nonce,
        evidence_uri_len: args.evidence_uri.len() as u8,
        commitment: *commitment.address(),
        verifier: *verifier.address(),
        evidence_hash: args.evidence_hash,
        attested_slot: Clock::get()?.slot,
        revoked_slot: 0,
        evidence_uri,
    };
    record.pack(&mut attestation.try_borrow_mut()?);
    Ok(())
}

/// RevokeAttestation (tag 2).
///
/// Accounts: verifier (signer), attestation (writable).
pub fn revoke_attestation(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    unpack_revoke(data)?;
    let [verifier, attestation, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };

    expect_signer(verifier)?;
    expect_writable(attestation)?;
    if !attestation.owned_by(program_id) {
        return Err(ProgramError::InvalidAccountOwner);
    }

    let record = {
        let data = attestation.try_borrow()?;
        if data.len() != ATTESTATION_LEN {
            return Err(ProgramError::InvalidAccountData);
        }
        Attestation::unpack(&data).ok_or(ProgramError::InvalidAccountData)?
    };
    let link_kind = [record.link_kind];
    let nonce = [record.nonce];
    expect_stored_pda(
        attestation,
        &[
            ATTESTATION_SEED,
            record.commitment.as_ref(),
            record.verifier.as_ref(),
            &link_kind,
            &nonce,
        ],
        record.bump,
        program_id,
    )?;
    if verifier.address() != &record.verifier {
        return Err(RegistryError::NotAttestationVerifier.into());
    }
    if record.state != ATTESTATION_ACTIVE {
        return Err(RegistryError::AlreadyRevoked.into());
    }

    let slot = Clock::get()?.slot;
    let mut data = attestation.try_borrow_mut()?;
    data[12] = ATTESTATION_REVOKED;
    data[120..128].copy_from_slice(&slot.to_le_bytes());
    Ok(())
}
