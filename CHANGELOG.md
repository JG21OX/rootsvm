# Changelog

All notable changes to RootSVM are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses [Semantic Versioning](https://semver.org/).

## [0.1.2] - 2027-01-01

### Fixed

- `/api/audit` program responses now report the same post-quantum classification in `elf.post_quantum` as in the top-level `post_quantum`, using the program's live upgrade authority. Previously `elf.post_quantum` assessed the bytecode as immutable.
- Strict sBPF v3 header check now matches the runtime loader (SIMD-0189). Trailing program headers, such as the `PT_NULL` header added by the Rust linker, are ignored, so Rust v3 programs are no longer reported as non-strict. The check also covers the header fields the loader validates and RootSVM previously skipped: `e_ident`, `e_version`, `e_ehsize`, `p_paddr`, `p_filesz` equal to `p_memsz`, segment bounds, and `e_entry` alignment and position inside `.text`. The same rules apply in the browser and Worker parser (`site/sbpf.js`).
- Token-2022 extension 21 is TokenGroup; ConfidentialMintBurn is 24. Mints with a TokenGroup extension are no longer flagged for confidential transfers.

### Added

- Attestation registry program (`programs/rootsvm-registry`), written with Pinocchio: `Commit` records a program's bytecode hash commitment, `Attest` records a verifier's check against a commitment, and `RevokeAttestation` marks an attestation revoked. Records cannot be closed. The program is deployed on Solana devnet at `9XLf4jK2gBKZSPxvNdUwQedU4WRvfJSBkPNnGwnX1XUV` and is not on mainnet.
- Lean 4 model of the registry instructions and proofs of its invariants in `proofs/registry`.
- `security.txt` embedded in the registry program, and a pinned Solana 4.4.2 version (`[workspace.metadata.cli]`) for `solana-verify` builds.
- Upgrade watch: a daily check of the Mainnet registry that records program upgrades, upgrade authority changes, closed programs, and mint, freeze, and Token-2022 extension authority changes, stored in Workers KV.
- Registry changes page at `/changes`, JSON at `/api/v1/changes`, RSS at `/changes.xml`, and a `recent_changes` MCP tool.
- Public `/api/v1/verdict` endpoint returning compact program and token mint audits, and a read-only MCP server at `/mcp` with `audit_program`, `audit_mint`, and `proof_chain` tools.
- `/llms.txt` describing the verdict endpoint, MCP tools, and rate limits.
- Five-link proof chain report (`proof_chain`) on `/api/audit` program responses and `/program/<ADDRESS>` pages, showing `model_proof`, `source_matches_model`, `compiler`, `bytecode_matches_source`, and `frozen` statuses with evidence and links.
- Server-side Lean Client proof lookup (`/api/bounties` and `/api/programs/<ADDRESS>` directory proofs) with 15-minute caching and graceful fallback when Lean's API is unavailable.

## [0.1.1] - 2026-12-28

### Changed

- Release workflow builds both macOS archives in one job.

## [0.1.0] - 2026-12-28

Initial release of RootSVM.

### Added

- sBPF ELF inspector: pure-Rust ELF64 parser that detects the sBPF ISA version (`v0`–`v3`), validates strict SIMD-0189 sBPF `v3` headers, and decodes invoked Solana syscalls.
- Solana program and token mint auditor: upgrade authority decoding for the BPF Upgradeable Loader, dual ProgramData SHA-256 digests (padded and stripped), mint and metadata checks, and Lean Client receipt attribution.
- Post-quantum readiness analysis: classifies programs by elliptic-curve syscall imports, embedded signature-verification precompile program IDs, and upgrade authority posture.
- Build verification: compares a local `.so` artifact against an on-chain `ProgramData` account.
- RootSVM language (`.rsvm`): parser, static checker, deterministic sBPF `v3` ELF64 compiler, and Lean 4 proof emitter, with emitted proofs verified by Lean 4.36.0 in CI.
- WASM browser runtime for compiling `.rsvm` programs in the rootsvm.com Playground.
- `rootsvm` command-line interface with `audit`, `elf`, `verify-build`, and `compile` commands.
- Mainnet Program Registry of 352 programs and a Token Mints Registry of 14 token mints on [rootsvm.com](https://rootsvm.com).
- Security policy, `/.well-known/security.txt`, trademarks notice, and `CHECKSUMS.sha256` for committed binary assets.
- Release archives of the `rootsvm` CLI for Linux x86_64, macOS arm64, and macOS x86_64, published with `SHA256SUMS.txt`.
