//! LiteSVM tests for the RootSVM attestation registry program.
//!
//! Build the program first:
//! `cargo build-sbf --manifest-path programs/rootsvm-registry/Cargo.toml --features bpf-entrypoint`

use litesvm::{types::TransactionResult, LiteSVM};
use rootsvm_registry::{
    state::{
        Attestation, Commitment, ATTESTATION_LEN, ATTESTATION_REVOKED, COMMITMENT_LEN,
        FLAG_TARGET_FROZEN,
    },
    ID, LOADER_ID,
};
use solana_account::Account;
use solana_instruction::{error::InstructionError, AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::Message;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use solana_transaction::{Transaction, TransactionError};

const SYSTEM_PROGRAM: Pubkey = Pubkey::new_from_array([0; 32]);

fn program_id() -> Pubkey {
    Pubkey::new_from_array(*ID.as_array())
}

fn loader_id() -> Pubkey {
    Pubkey::new_from_array(*LOADER_ID.as_array())
}

fn programdata_address(program: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[program.as_ref()], &loader_id()).0
}

fn commitment_address(target: &Pubkey, hash: &[u8; 32]) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[b"commitment", target.as_ref(), hash], &program_id())
}

fn attestation_address(
    commitment: &Pubkey,
    verifier: &Pubkey,
    link_kind: u8,
    nonce: u8,
) -> (Pubkey, u8) {
    Pubkey::find_program_address(
        &[
            b"attestation",
            commitment.as_ref(),
            verifier.as_ref(),
            &[link_kind],
            &[nonce],
        ],
        &program_id(),
    )
}

struct Target {
    program: Pubkey,
    programdata: Pubkey,
    authority: Keypair,
}

struct Env {
    svm: LiteSVM,
    payer: Keypair,
}

impl Env {
    fn new() -> Self {
        let mut svm = LiteSVM::new();
        let path = std::env::var("SBF_OUT_DIR").unwrap_or_else(|_| "../../target/deploy".into());
        svm.add_program_from_file(program_id(), format!("{path}/rootsvm_registry.so"))
            .expect("build the program with cargo build-sbf first");
        let payer = Keypair::new();
        svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();
        Self { svm, payer }
    }

    fn wallet(&mut self) -> Keypair {
        let key = Keypair::new();
        self.svm.airdrop(&key.pubkey(), 10_000_000_000).unwrap();
        key
    }

    /// Installs a loader v3 program. `authority` is `None` for a frozen program.
    fn add_target(&mut self, authority: Option<&Pubkey>, leftover: Option<&Pubkey>) -> Target {
        let program = Pubkey::new_unique();
        let programdata = programdata_address(&program);
        let mut program_bytes = Vec::new();
        program_bytes.extend_from_slice(&2u32.to_le_bytes());
        program_bytes.extend_from_slice(programdata.as_ref());
        self.svm
            .set_account(
                program,
                Account {
                    lamports: 1_000_000,
                    data: program_bytes,
                    owner: loader_id(),
                    executable: true,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let mut data = Vec::new();
        data.extend_from_slice(&3u32.to_le_bytes());
        data.extend_from_slice(&777u64.to_le_bytes());
        match authority.or(leftover) {
            Some(key) => {
                data.push(u8::from(authority.is_some()));
                data.extend_from_slice(key.as_ref());
            }
            None => {
                data.push(0);
                data.extend_from_slice(&[0; 32]);
            }
        }
        data.extend_from_slice(&[1, 2, 3, 4, 0, 0]);
        self.svm
            .set_account(
                programdata,
                Account {
                    lamports: 1_000_000,
                    data,
                    owner: loader_id(),
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        Target {
            program,
            programdata,
            authority: Keypair::new(),
        }
    }

    #[allow(clippy::result_large_err)]
    fn send(&mut self, ix: Instruction, signers: &[&Keypair]) -> TransactionResult {
        self.svm.expire_blockhash();
        let mut all = vec![&self.payer];
        for signer in signers {
            if signer.pubkey() != self.payer.pubkey() {
                all.push(signer);
            }
        }
        let tx = Transaction::new(
            &all,
            Message::new(&[ix], Some(&self.payer.pubkey())),
            self.svm.latest_blockhash(),
        );
        self.svm.send_transaction(tx)
    }

    fn account(&self, address: &Pubkey) -> Option<Account> {
        self.svm.get_account(address)
    }

    fn data(&self, address: &Pubkey) -> Vec<u8> {
        self.account(address).map(|a| a.data).unwrap_or_default()
    }
}

fn commit_ix(
    payer: &Pubkey,
    authority: &Pubkey,
    authority_signer: bool,
    target: &Target,
    commitment: &Pubkey,
    hash_kind: u8,
    hash: &[u8; 32],
) -> Instruction {
    let mut data = vec![0, hash_kind];
    data.extend_from_slice(hash);
    Instruction {
        program_id: program_id(),
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new_readonly(*authority, authority_signer),
            AccountMeta::new_readonly(target.program, false),
            AccountMeta::new_readonly(target.programdata, false),
            AccountMeta::new(*commitment, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
        ],
        data,
    }
}

#[allow(clippy::too_many_arguments)]
fn attest_ix(
    verifier: &Pubkey,
    commitment: &Pubkey,
    attestation: &Pubkey,
    link_kind: u8,
    status: u8,
    nonce: u8,
    evidence_hash: &[u8; 32],
    uri: &[u8],
) -> Instruction {
    let mut data = vec![1, link_kind, status, nonce];
    data.extend_from_slice(evidence_hash);
    data.push(uri.len() as u8);
    data.extend_from_slice(uri);
    Instruction {
        program_id: program_id(),
        accounts: vec![
            AccountMeta::new(*verifier, true),
            AccountMeta::new_readonly(*commitment, false),
            AccountMeta::new(*attestation, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
        ],
        data,
    }
}

fn revoke_ix(verifier: &Pubkey, signer: bool, attestation: &Pubkey) -> Instruction {
    Instruction {
        program_id: program_id(),
        accounts: vec![
            AccountMeta::new_readonly(*verifier, signer),
            AccountMeta::new(*attestation, false),
        ],
        data: vec![2],
    }
}

fn custom(result: &TransactionResult, code: u32) -> bool {
    matches!(
        result,
        Err(failed) if failed.err == TransactionError::InstructionError(0, InstructionError::Custom(code))
    )
}

fn fails_with(result: &TransactionResult, error: InstructionError) -> bool {
    matches!(
        result,
        Err(failed) if failed.err == TransactionError::InstructionError(0, error.clone())
    )
}

const HASH: [u8; 32] = [7; 32];
const EVIDENCE: [u8; 32] = [9; 32];

/// Commits `HASH` for an upgradeable target and returns the target and commitment.
fn committed(env: &mut Env) -> (Target, Pubkey) {
    let authority = Keypair::new();
    let mut target = env.add_target(Some(&authority.pubkey()), None);
    target.authority = authority;
    let (commitment, _) = commitment_address(&target.program, &HASH);
    let payer = env.payer.pubkey();
    let ix = commit_ix(
        &payer,
        &target.authority.pubkey(),
        true,
        &target,
        &commitment,
        0,
        &HASH,
    );
    let authority = target.authority.insecure_clone();
    env.send(ix, &[&authority]).expect("commit");
    (target, commitment)
}

fn attested(env: &mut Env, commitment: &Pubkey) -> (Keypair, Pubkey) {
    let verifier = env.wallet();
    let (attestation, _) = attestation_address(commitment, &verifier.pubkey(), 0, 0);
    let ix = attest_ix(
        &verifier.pubkey(),
        commitment,
        &attestation,
        0,
        0,
        0,
        &EVIDENCE,
        b"https://example.com/proof.json",
    );
    env.send(ix, &[&verifier]).expect("attest");
    (verifier, attestation)
}

#[test]
fn commit_by_upgrade_authority() {
    let mut env = Env::new();
    env.svm.warp_to_slot(5_000);
    let (target, commitment) = committed(&mut env);
    let account = env.account(&commitment).unwrap();
    assert_eq!(account.owner, program_id());
    assert_eq!(account.data.len(), COMMITMENT_LEN);
    assert_eq!(
        account.lamports,
        env.svm.minimum_balance_for_rent_exemption(COMMITMENT_LEN)
    );
    let record = Commitment::unpack(&account.data).unwrap();
    assert_eq!(record.target_program, target.program);
    assert_eq!(record.target_programdata, target.programdata);
    assert_eq!(record.bytecode_hash, HASH);
    assert_eq!(record.committer, target.authority.pubkey());
    assert_eq!(record.deploy_slot, 777);
    assert_eq!(record.commit_slot, 5_000);
    assert_eq!(record.programdata_len, 51);
    assert_eq!(record.flags, 0);
    assert_eq!(record.hash_kind, 0);
    assert_eq!(record.bump, commitment_address(&target.program, &HASH).1);
    assert_eq!(&account.data[..8], b"RSVMCMT1");
    assert_eq!(account.data[8], 1);
}

#[test]
fn commit_for_frozen_target_by_anyone() {
    let mut env = Env::new();
    let leftover = Pubkey::new_unique();
    let target = env.add_target(None, Some(&leftover));
    let (commitment, _) = commitment_address(&target.program, &HASH);
    let payer = env.payer.pubkey();
    // The leftover authority bytes do not grant rights, and account 1 need not sign.
    let ix = commit_ix(&payer, &leftover, false, &target, &commitment, 1, &HASH);
    env.send(ix, &[]).expect("commit frozen");
    let record = Commitment::unpack(&env.data(&commitment)).unwrap();
    assert_eq!(record.committer, payer);
    assert_eq!(record.flags, FLAG_TARGET_FROZEN);
    assert_eq!(record.hash_kind, 1);
}

#[test]
fn commit_into_prefunded_pda() {
    let mut env = Env::new();
    let authority = Keypair::new();
    let target = env.add_target(Some(&authority.pubkey()), None);
    let (commitment, _) = commitment_address(&target.program, &HASH);
    env.svm
        .set_account(
            commitment,
            Account {
                lamports: 1,
                data: vec![],
                owner: SYSTEM_PROGRAM,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
    let payer = env.payer.pubkey();
    let ix = commit_ix(
        &payer,
        &authority.pubkey(),
        true,
        &target,
        &commitment,
        0,
        &HASH,
    );
    env.send(ix, &[&authority]).expect("prefunded commit");
    let account = env.account(&commitment).unwrap();
    assert_eq!(account.owner, program_id());
    assert_eq!(
        account.lamports,
        env.svm.minimum_balance_for_rent_exemption(COMMITMENT_LEN)
    );
}

#[test]
fn commit_rejections() {
    let mut env = Env::new();
    let authority = Keypair::new();
    let target = env.add_target(Some(&authority.pubkey()), None);
    let (commitment, _) = commitment_address(&target.program, &HASH);
    let payer = env.payer.pubkey();

    // Wrong authority.
    let other = env.wallet();
    let ix = commit_ix(
        &payer,
        &other.pubkey(),
        true,
        &target,
        &commitment,
        0,
        &HASH,
    );
    let result = env.send(ix, &[&other]);
    assert!(custom(&result, 2), "{result:?}");

    // Authority did not sign.
    let ix = commit_ix(
        &payer,
        &authority.pubkey(),
        false,
        &target,
        &commitment,
        0,
        &HASH,
    );
    let result = env.send(ix, &[]);
    assert!(custom(&result, 2), "{result:?}");

    // Zero hash.
    let zero = [0; 32];
    let (zero_commitment, _) = commitment_address(&target.program, &zero);
    let ix = commit_ix(
        &payer,
        &authority.pubkey(),
        true,
        &target,
        &zero_commitment,
        0,
        &zero,
    );
    let result = env.send(ix, &[&authority]);
    assert!(custom(&result, 3), "{result:?}");

    // Unknown hash kind.
    let ix = commit_ix(
        &payer,
        &authority.pubkey(),
        true,
        &target,
        &commitment,
        2,
        &HASH,
    );
    let result = env.send(ix, &[&authority]);
    assert!(
        fails_with(&result, InstructionError::InvalidInstructionData),
        "{result:?}"
    );

    // Trailing byte.
    let mut ix = commit_ix(
        &payer,
        &authority.pubkey(),
        true,
        &target,
        &commitment,
        0,
        &HASH,
    );
    ix.data.push(0);
    let result = env.send(ix, &[&authority]);
    assert!(
        fails_with(&result, InstructionError::InvalidInstructionData),
        "{result:?}"
    );

    // Wrong commitment address.
    let wrong = Pubkey::new_unique();
    let ix = commit_ix(&payer, &authority.pubkey(), true, &target, &wrong, 0, &HASH);
    let result = env.send(ix, &[&authority]);
    assert!(custom(&result, 4), "{result:?}");

    // Substituted ProgramData account.
    let other_target = env.add_target(Some(&authority.pubkey()), None);
    let mut ix = commit_ix(
        &payer,
        &authority.pubkey(),
        true,
        &target,
        &commitment,
        0,
        &HASH,
    );
    ix.accounts[3] = AccountMeta::new_readonly(other_target.programdata, false);
    let result = env.send(ix, &[&authority]);
    assert!(custom(&result, 1), "{result:?}");

    // Wrong system program.
    let mut ix = commit_ix(
        &payer,
        &authority.pubkey(),
        true,
        &target,
        &commitment,
        0,
        &HASH,
    );
    ix.accounts[5] = AccountMeta::new_readonly(loader_id(), false);
    let result = env.send(ix, &[&authority]);
    assert!(
        fails_with(&result, InstructionError::IncorrectProgramId),
        "{result:?}"
    );

    // Missing accounts.
    let mut ix = commit_ix(
        &payer,
        &authority.pubkey(),
        true,
        &target,
        &commitment,
        0,
        &HASH,
    );
    ix.accounts.pop();
    let result = env.send(ix, &[&authority]);
    assert!(
        matches!(&result, Err(failed) if matches!(&failed.err, TransactionError::InstructionError(0, error) if format!("{error:?}") == "NotEnoughAccountKeys")),
        "{result:?}"
    );

    // Target owned by a program other than the BPF Upgradeable Loader.
    let foreign = env.add_target(Some(&authority.pubkey()), None);
    let mut account = env.account(&foreign.program).unwrap();
    account.owner = SYSTEM_PROGRAM;
    account.executable = false;
    env.svm.set_account(foreign.program, account).unwrap();
    let (foreign_commitment, _) = commitment_address(&foreign.program, &HASH);
    let ix = commit_ix(
        &payer,
        &authority.pubkey(),
        true,
        &foreign,
        &foreign_commitment,
        0,
        &HASH,
    );
    let result = env.send(ix, &[&authority]);
    assert!(custom(&result, 0), "{result:?}");

    // Target not executable.
    let plain = env.add_target(Some(&authority.pubkey()), None);
    let mut account = env.account(&plain.program).unwrap();
    account.executable = false;
    env.svm.set_account(plain.program, account).unwrap();
    let (plain_commitment, _) = commitment_address(&plain.program, &HASH);
    let ix = commit_ix(
        &payer,
        &authority.pubkey(),
        true,
        &plain,
        &plain_commitment,
        0,
        &HASH,
    );
    let result = env.send(ix, &[&authority]);
    assert!(custom(&result, 0), "{result:?}");

    // Invalid upgrade authority option byte.
    let mut account = env.account(&target.programdata).unwrap();
    account.data[12] = 2;
    env.svm.set_account(target.programdata, account).unwrap();
    let ix = commit_ix(
        &payer,
        &authority.pubkey(),
        true,
        &target,
        &commitment,
        0,
        &HASH,
    );
    let result = env.send(ix, &[&authority]);
    assert!(custom(&result, 0), "{result:?}");
    let mut account = env.account(&target.programdata).unwrap();
    account.data[12] = 1;
    env.svm.set_account(target.programdata, account).unwrap();

    // Program account with the wrong loader state.
    let buffer = env.add_target(Some(&authority.pubkey()), None);
    let mut account = env.account(&buffer.program).unwrap();
    account.data[0] = 1;
    account.executable = false;
    env.svm
        .set_account(
            buffer.program,
            Account {
                executable: false,
                ..account
            },
        )
        .unwrap();
    let (buffer_commitment, _) = commitment_address(&buffer.program, &HASH);
    let ix = commit_ix(
        &payer,
        &authority.pubkey(),
        true,
        &buffer,
        &buffer_commitment,
        0,
        &HASH,
    );
    let result = env.send(ix, &[&authority]);
    assert!(custom(&result, 0), "{result:?}");

    // Commit twice.
    let ix = commit_ix(
        &payer,
        &authority.pubkey(),
        true,
        &target,
        &commitment,
        0,
        &HASH,
    );
    env.send(ix, &[&authority]).expect("first commit");
    let before = env.data(&commitment);
    let ix = commit_ix(
        &payer,
        &authority.pubkey(),
        true,
        &target,
        &commitment,
        1,
        &HASH,
    );
    let result = env.send(ix, &[&authority]);
    assert!(
        fails_with(&result, InstructionError::AccountAlreadyInitialized),
        "{result:?}"
    );
    assert_eq!(env.data(&commitment), before);
}

#[test]
fn attest_happy_path_and_rent() {
    let mut env = Env::new();
    let (_, commitment) = committed(&mut env);
    env.svm.warp_to_slot(6_000);
    let (verifier, attestation) = attested(&mut env, &commitment);
    let account = env.account(&attestation).unwrap();
    assert_eq!(account.owner, program_id());
    assert_eq!(account.data.len(), ATTESTATION_LEN);
    assert_eq!(
        account.lamports,
        env.svm.minimum_balance_for_rent_exemption(ATTESTATION_LEN)
    );
    let record = Attestation::unpack(&account.data).unwrap();
    assert_eq!(record.commitment, commitment);
    assert_eq!(record.verifier, verifier.pubkey());
    assert_eq!(record.evidence_hash, EVIDENCE);
    assert_eq!(record.attested_slot, 6_000);
    assert_eq!(record.revoked_slot, 0);
    assert_eq!(record.state, 0);
    assert_eq!(
        &record.evidence_uri[..record.evidence_uri_len as usize],
        b"https://example.com/proof.json"
    );
    assert_eq!(&account.data[..8], b"RSVMATT1");

    let commitment_rent = env.svm.minimum_balance_for_rent_exemption(COMMITMENT_LEN);
    let attestation_rent = env.svm.minimum_balance_for_rent_exemption(ATTESTATION_LEN);
    println!("commitment rent: {commitment_rent} lamports");
    println!("attestation rent: {attestation_rent} lamports");
}

#[test]
fn attest_with_hash_only_and_each_link() {
    let mut env = Env::new();
    let (_, commitment) = committed(&mut env);
    let verifier = env.wallet();
    for link_kind in 0..=4u8 {
        for status in 0..=2u8 {
            let (attestation, _) =
                attestation_address(&commitment, &verifier.pubkey(), link_kind, status);
            let ix = attest_ix(
                &verifier.pubkey(),
                &commitment,
                &attestation,
                link_kind,
                status,
                status,
                &EVIDENCE,
                b"",
            );
            env.send(ix, &[&verifier]).expect("attest");
            let record = Attestation::unpack(&env.data(&attestation)).unwrap();
            assert_eq!(record.link_kind, link_kind);
            assert_eq!(record.status, status);
        }
    }
    for uri in [&b"ipfs://bafy"[..], &b"ar://abc"[..]] {
        let nonce = uri[0];
        let (attestation, _) = attestation_address(&commitment, &verifier.pubkey(), 0, nonce);
        let ix = attest_ix(
            &verifier.pubkey(),
            &commitment,
            &attestation,
            0,
            0,
            nonce,
            &[0; 32],
            uri,
        );
        env.send(ix, &[&verifier]).expect("attest uri");
    }
}

#[test]
fn attest_rejections() {
    let mut env = Env::new();
    let (_, commitment) = committed(&mut env);
    let verifier = env.wallet();
    let v = verifier.pubkey();
    let (attestation, _) = attestation_address(&commitment, &v, 0, 0);
    let uri = &b"https://example.com/a"[..];

    let cases: Vec<(Instruction, &str)> = vec![
        (
            attest_ix(&v, &commitment, &attestation, 5, 0, 0, &EVIDENCE, uri),
            "link kind",
        ),
        (
            attest_ix(&v, &commitment, &attestation, 0, 3, 0, &EVIDENCE, uri),
            "status",
        ),
        (
            attest_ix(&v, &commitment, &attestation, 0, 0, 0, &[0; 32], b""),
            "no evidence",
        ),
        (
            attest_ix(
                &v,
                &commitment,
                &attestation,
                0,
                0,
                0,
                &EVIDENCE,
                b"http://example.com",
            ),
            "scheme",
        ),
        (
            attest_ix(
                &v,
                &commitment,
                &attestation,
                0,
                0,
                0,
                &EVIDENCE,
                b"https:\xff\xfe",
            ),
            "utf-8",
        ),
        (
            attest_ix(
                &v,
                &commitment,
                &attestation,
                0,
                0,
                0,
                &EVIDENCE,
                &[b'a'; 97],
            ),
            "long uri",
        ),
    ];
    for (ix, label) in cases {
        let result = env.send(ix, &[&verifier]);
        assert!(result.is_err(), "{label} should fail");
    }
    assert!(env
        .account(&attestation)
        .map(|a| a.data.is_empty())
        .unwrap_or(true));

    // Nonexistent commitment.
    let missing = Pubkey::new_unique();
    let (missing_attestation, _) = attestation_address(&missing, &v, 0, 0);
    let ix = attest_ix(&v, &missing, &missing_attestation, 0, 0, 0, &EVIDENCE, uri);
    let result = env.send(ix, &[&verifier]);
    assert!(
        fails_with(&result, InstructionError::InvalidAccountOwner),
        "{result:?}"
    );

    // Commitment account owned by another program but holding commitment bytes.
    let fake = Pubkey::new_unique();
    env.svm
        .set_account(
            fake,
            Account {
                lamports: 1_000_000,
                data: env.data(&commitment),
                owner: loader_id(),
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
    let (fake_attestation, _) = attestation_address(&fake, &v, 0, 0);
    let ix = attest_ix(&v, &fake, &fake_attestation, 0, 0, 0, &EVIDENCE, uri);
    let result = env.send(ix, &[&verifier]);
    assert!(
        fails_with(&result, InstructionError::InvalidAccountOwner),
        "{result:?}"
    );

    // An attestation account passed as the commitment.
    let (_, existing) = attested(&mut env, &commitment);
    let (nested, _) = attestation_address(&existing, &v, 0, 0);
    let ix = attest_ix(&v, &existing, &nested, 0, 0, 0, &EVIDENCE, uri);
    let result = env.send(ix, &[&verifier]);
    assert!(
        fails_with(&result, InstructionError::InvalidAccountData),
        "{result:?}"
    );

    // Verifier did not sign.
    let other = env.wallet();
    let (other_attestation, _) = attestation_address(&commitment, &other.pubkey(), 1, 1);
    let mut ix = attest_ix(
        &other.pubkey(),
        &commitment,
        &other_attestation,
        1,
        0,
        1,
        &EVIDENCE,
        uri,
    );
    ix.accounts[0] = AccountMeta::new(other.pubkey(), false);
    let result = env.send(ix, &[]);
    assert!(result.is_err());

    // Wrong attestation PDA (nonce mismatch).
    let (wrong, _) = attestation_address(&commitment, &v, 0, 5);
    let ix = attest_ix(&v, &commitment, &wrong, 0, 0, 6, &EVIDENCE, uri);
    let result = env.send(ix, &[&verifier]);
    assert!(custom(&result, 4), "{result:?}");

    // Trailing byte after the URI.
    let mut ix = attest_ix(&v, &commitment, &attestation, 0, 0, 0, &EVIDENCE, uri);
    ix.data.push(0);
    let result = env.send(ix, &[&verifier]);
    assert!(
        fails_with(&result, InstructionError::InvalidInstructionData),
        "{result:?}"
    );

    // Duplicate attestation.
    let ix = attest_ix(&v, &commitment, &attestation, 0, 0, 0, &EVIDENCE, uri);
    env.send(ix, &[&verifier]).expect("attest");
    let ix = attest_ix(&v, &commitment, &attestation, 0, 0, 0, &EVIDENCE, uri);
    let result = env.send(ix, &[&verifier]);
    assert!(
        fails_with(&result, InstructionError::AccountAlreadyInitialized),
        "{result:?}"
    );
}

#[test]
fn revoke_by_verifier_only_once() {
    let mut env = Env::new();
    let (_, commitment) = committed(&mut env);
    let (verifier, attestation) = attested(&mut env, &commitment);
    let before = env.data(&attestation);

    // Another signer cannot revoke.
    let other = env.wallet();
    let ix = revoke_ix(&other.pubkey(), true, &attestation);
    let result = env.send(ix, &[&other]);
    assert!(custom(&result, 7), "{result:?}");

    // The verifier must sign.
    let ix = revoke_ix(&verifier.pubkey(), false, &attestation);
    let result = env.send(ix, &[]);
    assert!(result.is_err());
    assert_eq!(env.data(&attestation), before);

    env.svm.warp_to_slot(7_000);
    let ix = revoke_ix(&verifier.pubkey(), true, &attestation);
    let result = env.send(ix, &[&verifier]);
    let meta = result.expect("revoke");
    println!("revoke CU: {}", meta.compute_units_consumed);
    let after = env.data(&attestation);
    let record = Attestation::unpack(&after).unwrap();
    assert_eq!(record.state, ATTESTATION_REVOKED);
    assert_eq!(record.revoked_slot, 7_000);
    for i in 0..ATTESTATION_LEN {
        if i != 12 && !(120..128).contains(&i) {
            assert_eq!(before[i], after[i], "byte {i} changed");
        }
    }
    let account = env.account(&attestation).unwrap();
    assert_eq!(account.owner, program_id());
    assert_eq!(
        account.lamports,
        env.svm.minimum_balance_for_rent_exemption(ATTESTATION_LEN)
    );

    // Revoking twice fails and changes nothing.
    let ix = revoke_ix(&verifier.pubkey(), true, &attestation);
    let result = env.send(ix, &[&verifier]);
    assert!(custom(&result, 8), "{result:?}");
    assert_eq!(env.data(&attestation), after);

    // A commitment cannot be revoked as if it were an attestation.
    let ix = revoke_ix(&verifier.pubkey(), true, &commitment);
    let result = env.send(ix, &[&verifier]);
    assert!(
        fails_with(&result, InstructionError::InvalidAccountData),
        "{result:?}"
    );

    // Trailing byte.
    let mut ix = revoke_ix(&verifier.pubkey(), true, &attestation);
    ix.data.push(0);
    let result = env.send(ix, &[&verifier]);
    assert!(
        fails_with(&result, InstructionError::InvalidInstructionData),
        "{result:?}"
    );
}

#[test]
fn unknown_tag_and_empty_data_fail() {
    let mut env = Env::new();
    for data in [vec![], vec![3], vec![4]] {
        let ix = Instruction {
            program_id: program_id(),
            accounts: vec![],
            data,
        };
        let result = env.send(ix, &[]);
        assert!(
            fails_with(&result, InstructionError::InvalidInstructionData),
            "{result:?}"
        );
    }
}

#[test]
fn compute_units() {
    let mut env = Env::new();
    let authority = Keypair::new();
    let target = env.add_target(Some(&authority.pubkey()), None);
    let (commitment, _) = commitment_address(&target.program, &HASH);
    let payer = env.payer.pubkey();
    let ix = commit_ix(
        &payer,
        &authority.pubkey(),
        true,
        &target,
        &commitment,
        0,
        &HASH,
    );
    let meta = env.send(ix, &[&authority]).unwrap();
    println!("commit CU: {}", meta.compute_units_consumed);

    let frozen = env.add_target(None, None);
    let (frozen_commitment, _) = commitment_address(&frozen.program, &HASH);
    let ix = commit_ix(&payer, &payer, false, &frozen, &frozen_commitment, 0, &HASH);
    let meta = env.send(ix, &[]).unwrap();
    println!("commit (frozen) CU: {}", meta.compute_units_consumed);

    let verifier = env.wallet();
    let (attestation, _) = attestation_address(&commitment, &verifier.pubkey(), 0, 0);
    let ix = attest_ix(
        &verifier.pubkey(),
        &commitment,
        &attestation,
        0,
        0,
        0,
        &EVIDENCE,
        b"https://example.com/proof.json",
    );
    let meta = env.send(ix, &[&verifier]).unwrap();
    println!("attest CU: {}", meta.compute_units_consumed);

    let ix = revoke_ix(&verifier.pubkey(), true, &attestation);
    let meta = env.send(ix, &[&verifier]).unwrap();
    println!("revoke CU: {}", meta.compute_units_consumed);
}
