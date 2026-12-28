# rootsvm

Solana program and token mint verification helpers and a client for the [RootSVM](https://rootsvm.com) audit API. Zero dependencies, ESM only.

## Install

```sh
npm install rootsvm
```

## Usage

```js
import { isValidSolanaAddress, programUrl, mintUrl, auditAddress } from "rootsvm";

const usdc = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";

isValidSolanaAddress(usdc);
// true

programUrl("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
// "https://rootsvm.com/program/TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"

mintUrl(usdc);
// "https://rootsvm.com/mint/EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"

const report = await auditAddress(usdc);
```

## API

### `isValidSolanaAddress(addr)`

Returns `true` when `addr` is a string of 32 to 44 Base58 characters that decodes to exactly 32 bytes, and `false` otherwise.

### `programUrl(addr, baseUrl = "https://rootsvm.com")`

Returns the RootSVM program report URL for `addr`. Throws a `TypeError` when `addr` is not a valid Solana address.

### `mintUrl(addr, baseUrl = "https://rootsvm.com")`

Returns the RootSVM token mint report URL for `addr`. Throws a `TypeError` when `addr` is not a valid Solana address.

### `auditAddress(addr, { baseUrl = "https://rootsvm.com", fetchImpl = globalThis.fetch } = {})`

Validates `addr`, requests `${baseUrl}/api/audit?address=<addr>`, and resolves to the parsed JSON audit report. Throws a `TypeError` when `addr` is not a valid Solana address, and an `Error` when the response status is not successful.

Requires Node.js 18 or newer, or any runtime with a global `fetch`.

## Links

- RootSVM: [rootsvm.com](https://rootsvm.com)
- Source: [github.com/JG21OX/rootsvm](https://github.com/JG21OX/rootsvm/tree/main/packages/rootsvm)

## License

MIT
