# rootsvm-registry

`rootsvm-registry` is a Solana program that records bytecode hash commitments for programs deployed with the BPF Upgradeable Loader, and attestations that verifiers write against those commitments.

**Status: deployed on Solana devnet.** The program id is `9XLf4jK2gBKZSPxvNdUwQedU4WRvfJSBkPNnGwnX1XUV`. The program is not on mainnet.

## What it records

- **Commitment** (164 bytes), at the PDA `["commitment", target_program, bytecode_hash]`. One commitment exists per target program and hash. It stores the target program, its ProgramData address, the supplied hash and hash kind, the committer, the ProgramData deploy slot, the commit slot, and `programdata_len` (the ProgramData account's data length, including the 45-byte header). The program does not hash ProgramData; readers recompute the hash and compare.
- **Attestation** (232 bytes), at the PDA `["attestation", commitment, verifier, [link_kind], [nonce]]`. It stores the commitment, the verifier, the proof chain link, the status, an evidence hash, an evidence URI of up to 96 bytes, and the attested and revoked slots.

Anyone can write an attestation. An attestation records what one verifier checked; it is not a safety rating. Records cannot be closed.

A commitment is written once and keeps the deploy slot from when it was first committed. If a program is upgraded and later returns to earlier bytecode, a new commitment for that hash cannot be written, because the earlier one still exists and still accepts attestations. To check the current deployment, compare the stored hash with the hash of the target's current ProgramData.

## Instructions

| Tag | Instruction | Accounts |
| --- | --- | --- |
| 0 | `Commit` | payer (signer, writable), authority (signer if the target is upgradeable), target program, target ProgramData, commitment (writable), system program |
| 1 | `Attest` | verifier (signer, writable), commitment, attestation (writable), system program |
| 2 | `RevokeAttestation` | verifier (signer), attestation (writable) |

`Commit` data is `hash_kind` (1 byte) and `bytecode_hash` (32 bytes). If the target has an upgrade authority, that authority must sign and is stored as the committer. If the target is frozen, anyone may commit and the payer is stored as the committer. The hash must not be all zeros, `hash_kind` must be 0 (padded SHA-256) or 1 (stripped SHA-256), and an existing commitment is never overwritten.

`Attest` data is `link_kind`, `status`, `nonce`, `evidence_hash` (32 bytes), `uri_len`, and the URI. `link_kind` is 0 to 4 (model proof, source matches model, compiler, bytecode matches source, frozen) and `status` is 0 to 2 (proved, checked, broken). The URI must be valid UTF-8 and start with `https://`, `ipfs://`, or `ar://`. An empty URI is allowed only with a nonzero evidence hash.

`RevokeAttestation` has no data after the tag. Only the verifier that wrote an active attestation can revoke it. Revocation sets the state to revoked and records the slot; it changes no other byte and does not close the account. Revoking an already revoked attestation fails.

Unknown tags, invalid values, and trailing bytes are rejected. A PDA that already holds lamports can still be created.

## Rent

At 2,575 lamports per byte, a commitment needs 751,900 lamports (0.0007519 SOL) and an attestation needs 927,000 lamports (0.000927 SOL).

## Build and test

```sh
cargo build-sbf --manifest-path programs/rootsvm-registry/Cargo.toml
```

```sh
cargo test -p rootsvm-registry --features program-tests
```

The tests run the compiled program in LiteSVM and need the `.so` from the build step. `cargo build-sbf` also writes a `rootsvm_registry-keypair.json` next to the `.so`; it is ignored by git and is not the program id.

## Lean model

[`proofs/registry`](../../proofs/registry) contains a Lean 4 model of the three instructions and proofs of its invariants: commit authority, commitment binding, write-once commitments, attestation authorship, revocation by the author only, revoked attestations staying revoked, records never being removed, lamport conservation when a PDA is funded, and rejection of malformed instruction data. These are proofs about the model, not about the compiled bytecode.

```sh
cd proofs/registry && lake build
```

## Strict sBPF v3 header check

RootSVM 0.1.1 and earlier reported this program, and other Rust sBPF v3 programs, as non-strict because of the trailing `PT_NULL` program header that the Rust linker adds. The runtime loader ignores that header. The strict header check now follows the loader, and this program passes it.

## Verified build

The devnet deployment matches the `solana-verify` build of this source. Remote verification is not set up yet; it will run after a mainnet deployment.

The program embeds a `security.txt` with the project contacts and a link to the repository [security policy](../../SECURITY.md). `source_revision` and `source_release` are not set, because a commit hash cannot be embedded in the build it identifies.

To reproduce the build in the verified-build Docker image (Solana 4.4.2, pinned in the root `Cargo.toml`), run from the repository root with Docker running:

```sh
solana-verify build --library-name rootsvm_registry
```

```sh
solana-verify get-executable-hash target/deploy/rootsvm_registry.so
```
