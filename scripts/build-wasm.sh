#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

RUSTFLAGS="--remap-path-prefix=${HOME}=/build --remap-path-prefix=${ROOT_DIR}=/src ${RUSTFLAGS:-}" \
  cargo build --release --target wasm32-unknown-unknown -p rootsvm-wasm

WASM_SRC="target/wasm32-unknown-unknown/release/rootsvm_wasm.wasm"
WASM_DST="site/assets/rootsvm_wasm.wasm"
mkdir -p site/assets
cp "$WASM_SRC" "$WASM_DST"

cargo run --release -p rootsvm-cli -- compile examples/vault_v1.rsvm --out-dir /tmp/rootsvm-vault-example
cp /tmp/rootsvm-vault-example/vault_v1.so site/assets/vault_v1.so
rm -rf /tmp/rootsvm-vault-example

ls -lh "$WASM_DST" site/assets/vault_v1.so
