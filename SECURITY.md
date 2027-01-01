# Security Policy

## Supported versions

Security fixes are applied to the `main` branch and deployed to [rootsvm.com](https://rootsvm.com).

| Version | Supported |
| --- | --- |
| `main` / [rootsvm.com](https://rootsvm.com) | Yes |

## Reporting a vulnerability

Please report vulnerabilities privately. Do not open a public GitHub issue for a suspected vulnerability.

- GitHub Security Advisories: https://github.com/JG21OX/rootsvm/security/advisories/new
- Email: hello@countyroot.com

Include the affected component, steps to reproduce, and the impact you observed.

We aim to acknowledge reports within 72 hours.

## Scope

This policy covers:

- [rootsvm.com](https://rootsvm.com)
- The Worker API, including `/api/audit`
- The Rust crates `rootsvm-audit`, `rootsvm-lang`, `rootsvm-wasm`, and `rootsvm-cli`
- The registry program in `programs/rootsvm-registry` (deployed on Solana devnet at `9XLf4jK2gBKZSPxvNdUwQedU4WRvfJSBkPNnGwnX1XUV`; not on mainnet)

RootSVM is read-only and non-custodial. It does not connect to wallets and does not issue a token. It never signs or sends transactions.

## Verifying committed binaries

Committed binary assets are listed in [CHECKSUMS.sha256](CHECKSUMS.sha256). From the repository root:

```sh
sha256sum -c CHECKSUMS.sha256
```

The contact details for security reports are also published at [https://rootsvm.com/.well-known/security.txt](https://rootsvm.com/.well-known/security.txt).
