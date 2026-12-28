# rootsvm-cli

The `rootsvm` command-line interface for RootSVM: Solana program audits, sBPF ELF analysis, local build verification, and `.rsvm` compilation.

```sh
cargo install rootsvm-cli
```

The installed binary is named `rootsvm`:

```sh
rootsvm --help
rootsvm audit program <PROGRAM_ID>
rootsvm elf <FILE.so>
rootsvm compile <FILE.rsvm>
```

Prebuilt archives for Linux x86_64, macOS arm64, and macOS x86_64 are published on [GitHub Releases](https://github.com/JG21OX/rootsvm/releases).

`rootsvm` reads program accounts from a Solana RPC endpoint and receipts from the public Lean Client API. It never signs or sends transactions.

Project: [rootsvm.com](https://rootsvm.com) · Source: [github.com/JG21OX/rootsvm](https://github.com/JG21OX/rootsvm)

## License

MIT
