# rootsvm-audit

Read-only Solana program audit library for RootSVM.

- Decodes BPF Upgradeable Loader Program and ProgramData accounts, including the upgrade authority option byte.
- Computes padded and stripped SHA-256 digests of the ProgramData ELF region.
- Analyzes sBPF ELF64 binaries and decodes invoked Solana syscalls, including post-quantum readiness classification.
- Compares a local `.so` build against an on-chain `ProgramData` account.
- Decodes SPL Token and Token-2022 mints and Metaplex Token Metadata accounts.
- Looks up Lean Client receipts with strict program-address attribution and classifies verification gaps.
- Renders JSON and Markdown reports.

The default `network` feature enables the blocking RPC and Lean Client HTTP client. Disable default features for a pure decoding and analysis library without network access.

```toml
[dependencies]
rootsvm-audit = "0.1.1"
```

The library reads public account data only. It never signs or sends transactions.

Project: [rootsvm.com](https://rootsvm.com) · Source: [github.com/JG21OX/rootsvm](https://github.com/JG21OX/rootsvm)

## License

MIT
