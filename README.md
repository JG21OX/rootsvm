# RootSVM

RootSVM is an open-source sBPF bytecode verifier, live Solana mainnet program registry, and formally verifiable contract toolchain: it audits deployed programs on-chain, inspects sBPF ELFs and syscalls, verifies local builds against mainnet `ProgramData`, measures how far published proofs reach toward deployed bytecode, and compiles `.rsvm` programs into deterministic sBPF `v3` ELFs paired with Lean 4 proofs.

`rootsvm` reads program accounts from a Solana RPC endpoint and receipts from the public Lean Client API. It never signs or sends transactions.

## What it includes

- **Upgrade authority.** Decodes the BPF Upgradeable Loader Program and ProgramData accounts. The upgrade authority is decided by the option byte at offset 12 of the ProgramData account: `0` means immutable, even when bytes `13..45` still hold a former authority, and `1` means upgradeable by the key in bytes `13..45`.
- **Dual ProgramData SHA-256.** Computes two digests of the ELF region `programdata[45..]`:
  - `padded_sha256`: the full region, including trailing zero padding.
  - `stripped_sha256`: the region with trailing `0x00` bytes removed.

  An optional expected hash is reported as matching the padded digest, the stripped digest, both, or neither.
- **sBPF ELF & syscall analysis.** Pure-Rust ELF64 parser that detects sBPF ISA version (`v0`–`v3`), checks sBPF `v3` headers against the strict SIMD-0189 rules enforced by the runtime loader (`EM_BPF = 247`, an optional `PF_R` `.rodata` segment followed by the `PF_X` `.text` segment, and `e_entry` inside `.text`; later program headers are ignored), exact ELF extent vs trailing zero padding, section layout, CPI/panic/crypto capabilities, and all invoked Solana syscalls decoded via Murmur3 32-bit (seed 0).
- **Post-quantum readiness.** Classifies each program's imported sBPF syscalls into quantum-vulnerable elliptic-curve syscalls (`sol_secp256*`, `sol_alt_bn128_*`, `sol_curve_*`) and hash / post-quantum syscalls (`sol_keccak_p1600` from proposed SIMD-0579 [Idea, not yet active on mainnet], `sol_sha256`, `sol_sha512`, `sol_keccak256`, `sol_blake3`, `sol_poseidon`). The audit also scans the ELF bytes, including `.rodata`, for the 32-byte program IDs of the native signature-verification precompiles `Ed25519SigVerify111111111111111111111111111`, `KeccakSecp256k11111111111111111111111111111`, and `Secp256r1SigVerify1111111111111111111111111`. A program is `ecc_bytecode` when it imports an elliptic-curve syscall or embeds one of those precompile program IDs. Every program and ELF report carries a `post_quantum` object with `status` (`pq_ready`: immutable with no elliptic-curve imports and no embedded ECC precompile program IDs; `upgrade_authority_exposed`: no elliptic-curve imports or embedded ECC precompile program IDs, but upgradeable by an on-curve Ed25519 key (`ed25519_upgradeable`) or an off-curve PDA / multisig (`pda_or_off_curve_authority`); `ecc_bytecode`: elliptic-curve syscall imports or embedded ECC precompile program IDs detected), `upgrade_authority_posture` (`immutable` or `ed25519_upgradeable`), `ecc_syscalls`, `ecc_precompiles`, `hash_syscalls`, `uses_keccak_p1600`, `uses_sha512`, `bn254_exposed`, `immutable_ecc_locked`, and `summary`. `bn254_exposed` is true when any `sol_alt_bn128_*` syscall is present; BN254 (`alt_bn128`) carries near-term classical weakness risk in addition to post-quantum exposure. `immutable_ecc_locked` is true when the program is `ecc_bytecode` and has no upgrade authority: there is no upgrade authority key to compromise, but the elliptic-curve verification is permanently locked in and cannot migrate if the curve weakens. The Mainnet Program Registry summarizes and filters these tiers, including Immutable ECC and BN254.
- **Build verification.** Compares a local `.so` artifact against an on-chain `ProgramData` account, reporting `ExactElfMatch`, `StrippedMatch`, or `Mismatch` with the first differing byte offset and Lean Client receipt hash binding.
- **RootSVM language compiler (`.rsvm`).** Parses and statically checks `.rsvm` programs (account mutability, `owner = self`, syscall allowlist, zero panic/abort syscalls) and emits a deterministic strict SIMD-0189 sBPF `v3` ELF64 (`.so`) with real Solana input ABI parsing and runtime checks (loadable in Agave and LiteSVM), a compiling Lean 4.36+ abstract specification & invariant proof module (`.lean`), and a JSON build receipt (`.receipt.json`). See [docs/LANGUAGE_SPEC.md](docs/LANGUAGE_SPEC.md).
- **Mints and metadata.** Optionally decodes SPL Token and Token-2022 mints (mint authority, freeze authority, supply, decimals) and the Metaplex Token Metadata account (update authority, `is_mutable`).
- **Live mint verification (web).** The Live Auditor on [rootsvm.com](https://rootsvm.com) accepts a program ID or an SPL Token / Token-2022 mint address and detects the account owner automatically. For mints it returns a Mint Audit Report with the token standard, name and symbol (Token-2022 inline metadata or Metaplex Token Metadata), exact supply and decimals, mint and freeze authorities, every Token-2022 extension with its control authorities (permanent delegate, mint close authority, transfer fee, transfer hook, pausable, metadata pointer, and others), the Metaplex Token Metadata account derived as a program-derived address, and a post-quantum authority posture (`pq_ready` when every control authority is revoked or unset, otherwise `authority_exposed` with each active Ed25519 authority listed; Token-2022 Confidential Transfer is flagged as elliptic-curve ElGamal exposure). If the address is a token account rather than a mint, the response identifies the underlying mint so it can be audited directly. Mint reports are available at `/mint/<ADDRESS>` and program reports at `/program/<ADDRESS>`; both link to Solana Explorer.
- **Mainnet and Devnet (web).** The Live Auditor provides a `Mainnet | Devnet` selector and audits Solana Mainnet by default. Selecting Devnet, or opening `/program/<ADDRESS>?cluster=devnet` or `/mint/<ADDRESS>?cluster=devnet`, reads the account from Solana Devnet RPC; Devnet reports carry a `DEVNET` badge, and their Solana Explorer links include `?cluster=devnet`. The `/api/audit` endpoint accepts an optional `cluster` query parameter (`mainnet` by default, or `devnet`; any other value returns HTTP 400) and includes `cluster` in every response. OtterSec Verified Builds indexes Solana Mainnet only, so Devnet program reports return `verified_build.status` of `not_applicable`. The Mainnet Program Registry remains Mainnet-only. A `SOLANA_RPC_URL` Worker secret set to a Helius Mainnet RPC URL is reused for Devnet by deriving the corresponding `devnet.helius-rpc.com` URL; a dedicated `SOLANA_DEVNET_RPC_URL` secret takes precedence when set.
- **Proof chain report (web).** Every live program audit (`/api/audit` and `/program/<ADDRESS>`) includes a five-link `proof_chain` report (`model_proof`, `source_matches_model`, `compiler`, `bytecode_matches_source`, `frozen`), each marked `proved`, `checked`, `not_checked`, or `broken` with links and evidence. Accepted Lean Client bounty and directory proofs are fetched server-side and cached for 15 minutes; if Lean's API is unavailable, link 1 reports `not_checked` without failing the audit.
- **Lean Client receipts.** Looks up `/api/programs/{address}` and statement records on the public Lean Client API, decodes `UNMODELLED_SYSCALL:0x...` flags to their Solana syscall names, and attributes a receipt only when it records the exact program address being inspected.
- **Gap classification.** Classifies each program from the receipts attributed to it.

## Gap classes

| Class | Meaning |
| --- | --- |
| `None` | No Lean Client receipts are attributed to this program address. |
| `ModelOnly` | Receipts prove a model of the program rather than its source or bytecode, or carry `UNMODELLED_SYSCALL` or another unproved gap to the deployed ELF. |
| `SourceLevel` | Receipts are bound to source without bytecode equivalence. |
| `BytecodeEquivalent` | An accepted bytecode receipt binds the on-chain ELF hash (padded or stripped) with no unmodelled gaps. |

Only accepted receipts count. A bytecode receipt counts toward `BytecodeEquivalent` only when its `build_hash` equals the padded or stripped on-chain digest and it has no `UNMODELLED_SYSCALL` flag.

## Quickstart

Requires Rust 1.85 or later.

```sh
cargo build --release
```

The binary is `target/release/rootsvm`.

## Usage

### Compile a RootSVM (`.rsvm`) program

Compile an `.rsvm` source file into a minimal sBPF `v3` `.so`, Lean 4 proof file, and build receipt:

```sh
rootsvm compile examples/vault_v1.rsvm --out-dir ./build
rootsvm elf ./build/vault_v1.so
```

Compile the post-quantum-safe vault, which declares `pq_safe;`:

```sh
rootsvm compile examples/pq_vault_v1.rsvm --out-dir ./build
rootsvm elf ./build/pq_vault_v1.so --format json
```

Run static type, account-safety, and syscall checks without writing files:

```sh
rootsvm compile examples/vault_v1.rsvm --check-only
```

### Audit deployed programs

Audit one program:

```sh
rootsvm audit program 3KJ6NJxvb9oWT5xQ4XnNhnYfXVZ6QiMqztf1KV3nxfZN
```

Audit a program with a mint and an expected hash:

```sh
rootsvm audit program 3KJ6NJxvb9oWT5xQ4XnNhnYfXVZ6QiMqztf1KV3nxfZN --mint 5tConchMtiR35zP76Vbz1uv8xoG5APhwchX36Cj8base --expected-hash b1f1d4a73818cefc3f3e37883ce57bebaf3a663b507b8603230fb86083da5a48
```

Compare programs side by side:

```sh
rootsvm audit compare 3KJ6NJxvb9oWT5xQ4XnNhnYfXVZ6QiMqztf1KV3nxfZN 9r6KKsvm1iubwQgDKstKQqyZJxXr7KYA9MvAPBvAb1R
```

Audit a manifest or Lean Client round:

```sh
rootsvm audit manifest examples/percolator-r17.json --format json
rootsvm audit manifest examples/lean-client-mainnet.json
rootsvm audit manifest examples/solana-flagship.json
rootsvm audit manifest examples/rebase.json
rootsvm audit round percolator-r17
```

### Analyze an sBPF ELF

Inspect an on-chain program's sBPF ELF directly from mainnet or analyze a local `.so` file:

```sh
rootsvm elf 3KJ6NJxvb9oWT5xQ4XnNhnYfXVZ6QiMqztf1KV3nxfZN
rootsvm elf target/deploy/my_program.so --format json
```

### Verify a local build against mainnet

Compare a local `.so` artifact against a deployed on-chain program:

```sh
rootsvm verify-build 3KJ6NJxvb9oWT5xQ4XnNhnYfXVZ6QiMqztf1KV3nxfZN target/deploy/my_program.so
rootsvm verify-build 5wKJyhyfQg7gWXkk6s8pMCCLBAFwzXJgsDNozaDDsGcp ./percolator.so --format json
```

Common audit options:

| Option | Description |
| --- | --- |
| `--format markdown\|json` | Output format (default `markdown`). |
| `-o, --output <FILE>` | Write the report to a file. |
| `--rpc <URL>` | Solana JSON-RPC endpoint (default `https://api.mainnet-beta.solana.com`). |
| `--lean-api <URL>` | Lean Client API base URL (default `https://leanclient.app`). |
| `--skip-lean` | Skip Lean Client lookups. |
| `--check-verified-build` | Check published verified-build hashes from OtterSec `solana-verify` (`https://verify.osec.io/status/<program_id>`) and attributed Lean Client receipts against the live ProgramData SHA-256 digests. |
| `--osec-api <URL>` | OtterSec verified programs API base URL (default `https://verify.osec.io`). |

## API for agents

RootSVM provides a public, read-only HTTP API and MCP server for AI agents and other applications. No API key is required. `cluster` is `mainnet` (default) or `devnet`.

```sh
curl -s "https://rootsvm.com/api/v1/verdict?address=TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
```

```sh
curl -s "https://rootsvm.com/api/v1/verdict?address=EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v&cluster=mainnet"
```

The response is a compact JSON summary of the same audit shown on rootsvm.com. Token `supply` is a decimal string in the token's smallest unit. Successful audits are cached for 60 seconds. The Worker limits API and MCP requests to 30 per minute per IP address in each Worker isolate.

To add the MCP server, choose a remote server using Streamable HTTP in your MCP client and enter `https://rootsvm.com/mcp`. No authentication is needed. Its tools are `audit_program`, `audit_mint`, `proof_chain`, and `recent_changes`. The first three take `address` and an optional `cluster`.

### Registry changes

A daily check at 07:00 UTC compares each Mainnet registry program and token mint with the previous day's finalized state and records program upgrades, upgrade authority changes, closed programs, and mint, freeze, and Token-2022 extension authority changes. The results are listed at [rootsvm.com/changes](https://rootsvm.com/changes), as JSON at [`/api/v1/changes`](https://rootsvm.com/api/v1/changes), as RSS at [`/changes.xml`](https://rootsvm.com/changes.xml), and through the MCP `recent_changes` tool. The check stores its snapshot and change log in the Workers KV namespace bound as `WATCH`.

```sh
curl -s https://rootsvm.com/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"audit_program","arguments":{"address":"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"}}}'
```

See [llms.txt](https://rootsvm.com/llms.txt) for a summary. Facts from on-chain data and public sources, not a safety rating.

## Example manifests

| Manifest | Contents |
| --- | --- |
| `examples/percolator-r17.json` | The five Percolator round 17 programs, each with the round's certified SHA-256. |
| `examples/lean-client-mainnet.json` | Programs listed in the Lean Client mainnet program directory, including the reBase Router and reBase Price Observer deployments. |
| `examples/solana-core-spl.json` | Solana Core & SPL: SPL Token, Token-2022, Stake Pool, Governance, Account Compression, Metaplex, Solana Name Service, Light, Squads, Address Lookup Table, Config, Feature Gate, Single-Validator Stake Pool and Subscriptions programs. No expected hashes are pinned. |
| `examples/solana-flagship.json` | Solana DeFi & Flagship: widely used Solana mainnet DEX, lending, perpetuals, staking, launchpad, bridge, oracle and NFT programs. No expected hashes are pinned, so the expected-hash check is not applied. |
| `examples/rebase.json` | The reBase Router and reBase Price Observer, with expected hashes and the reBase mint. |
| `examples/solana-bridges-oracles.json` | Solana Bridges, Oracles & DePIN: Circle CCTP, deBridge DLN, Mayan, Chainlink CCIP, Axelar, Across, LI.FI, Lombard, M0 Portal, Kamino Scope, RedStone, Stork, MagicBlock, Ondo, Pyth, Nosana and Helium programs. No expected hashes are pinned. |
| `examples/solana-verified-ecosystem.json` | Solana Verified Ecosystem: OtterSec `solana-verify` verified mainnet programs, including Jito Merkle Distributor, Kamino Farms, Manifest, ORE, Fragmetric, Sanctum S value calculators, Ondo Global Markets and MagicBlock. No expected hashes are pinned. |

`scripts/build-site.sh` audits `examples/percolator-r17.json`, `examples/lean-client-mainnet.json`, `examples/solana-core-spl.json`, `examples/solana-flagship.json`, `examples/solana-bridges-oracles.json` and `examples/solana-verified-ecosystem.json` and writes `site/data/scorecard.json` for the [RootSVM Mainnet Program Registry](https://rootsvm.com).

## Manifest format

```json
{
  "name": "reBase",
  "programs": [
    {
      "name": "reBase Router",
      "address": "3KJ6NJxvb9oWT5xQ4XnNhnYfXVZ6QiMqztf1KV3nxfZN",
      "expected_hash": "b1f1d4a73818cefc3f3e37883ce57bebaf3a663b507b8603230fb86083da5a48"
    }
  ],
  "mints": ["5tConchMtiR35zP76Vbz1uv8xoG5APhwchX36Cj8base"]
}
```

- `programs[].expected_hash` may also be written as `expected_sha256` or `certified_sha256`.
- `programs[].mints` checks mints for one program; top-level `mints` checks them for every program.
- `rpc_url` and `lean_api_url` may be set in the manifest; command-line options take precedence.
- `round` is an optional Lean Client round id shown in the report.

## Workspace

| Crate | Purpose |
| --- | --- |
| `crates/rootsvm-audit` | Library: RPC client, loader, sBPF ELF & syscall analyzer, build verifier, mint and metadata decoders, dual SHA-256, Lean Client client, gap classifier, report renderers. |
| `crates/rootsvm-lang` | RootSVM language (`.rsvm`) parser, static checker, Lean 4 proof emitter, and deterministic sBPF `v3` ELF64 compiler, including the `pq_safe;` directive. |
| `crates/rootsvm-wasm` | WebAssembly bindings for `rootsvm-lang` powering `.rsvm` compilation in the browser Playground. |
| `site/sbpf.js` | Pure-JS sBPF ELF64 and post-quantum analyzer shared by the Cloudflare Worker and browser ELF Inspector for zero-WASM cold-start latency alongside `crates/rootsvm-audit`. |
| `crates/rootsvm-cli` | The `rootsvm` binary. |
| `programs/rootsvm-registry` | Solana program that records bytecode hash commitments and verifier attestations. Deployed on Solana devnet at `9XLf4jK2gBKZSPxvNdUwQedU4WRvfJSBkPNnGwnX1XUV`; not on mainnet. See its [README](programs/rootsvm-registry/README.md). |
| `proofs/registry` | Lean 4 model of the registry program instructions, with proofs of its invariants. |

## Tests

```sh
cargo test
```

## Releases & Verification

Tagged releases on [GitHub Releases](https://github.com/JG21OX/rootsvm/releases) publish `rootsvm` CLI archives for Linux x86_64, macOS arm64, and macOS x86_64, along with `rootsvm_wasm.wasm`, `vault_v1.so`, and `SHA256SUMS.txt`. Each CLI archive contains the `rootsvm` binary, `LICENSE`, `TRADEMARKS.md`, and `README.md`.

Download the archive for your platform and `SHA256SUMS.txt` into the same directory, then check the archive against its listed digest:

```sh
grep '  rootsvm-v0.1.2-linux-x86_64.tar.gz$' SHA256SUMS.txt | sha256sum -c -
```

Use the archive name you downloaded. On macOS, run `shasum -a 256 -c -` instead of `sha256sum -c -`. If every file listed in `SHA256SUMS.txt` is in the directory, `sha256sum -c SHA256SUMS.txt` checks all of them. Each checked file must report `OK`.

## License

The source code and documentation are licensed under the MIT License. See [LICENSE](LICENSE).

The RootSVM name, wordmark, and logo are not covered by the MIT License. See [TRADEMARKS.md](TRADEMARKS.md).

To report a vulnerability, see [SECURITY.md](SECURITY.md). Committed binary assets can be checked against [CHECKSUMS.sha256](CHECKSUMS.sha256).
