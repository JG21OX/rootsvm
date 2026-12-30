# rootsvm-lang

RootSVM language (`.rsvm`) compiler.

- Parses and statically checks `.rsvm` programs, including account mutability, `owner = self`, and the syscall allowlist.
- Emits a deterministic, strict SIMD-0189 sBPF `v3` ELF64 shared object (`.so`) with zero panic or abort syscalls.
- Emits a self-contained Lean 4 proof and model file (`.lean`).
- Writes a JSON build receipt binding the source, ELF, and Lean digests together.

```toml
[dependencies]
rootsvm-lang = "0.1.1"
```

The language specification is in [docs/LANGUAGE_SPEC.md](https://github.com/JG21OX/rootsvm/blob/main/docs/LANGUAGE_SPEC.md).

Project: [rootsvm.com](https://rootsvm.com) · Source: [github.com/JG21OX/rootsvm](https://github.com/JG21OX/rootsvm)

## License

MIT
