# rootsvm-wasm

WebAssembly build of the RootSVM language (`.rsvm`) compiler and sBPF ELF64 analyzer.

The crate exposes a minimal linear-memory C ABI for the `wasm32-unknown-unknown` target, so browsers can compile `.rsvm` programs into deterministic sBPF `v3` ELF64 binaries, Lean 4 proofs, build receipts, and ELF analysis reports. It powers the `.rsvm` Playground on [rootsvm.com](https://rootsvm.com).

Build the module with:

```sh
cargo build --release --locked -p rootsvm-wasm --target wasm32-unknown-unknown
```

Source: [github.com/JG21OX/rootsvm](https://github.com/JG21OX/rootsvm)

## License

MIT
