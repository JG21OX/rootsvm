#!/usr/bin/env bash
# Builds site/data/scorecard.json from live `rootsvm audit` JSON output.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

command -v jq >/dev/null 2>&1 || { echo "error: jq is required" >&2; exit 1; }

BIN="$ROOT/target/release/rootsvm"
if [[ ! -x "$BIN" ]] || [[ -n "$(find crates Cargo.toml Cargo.lock -newer "$BIN" -print -quit 2>/dev/null)" ]]; then
  cargo build --release --quiet
fi

MANIFESTS=(examples/percolator-r17.json examples/lean-client-mainnet.json examples/solana-core-spl.json examples/solana-flagship.json examples/solana-bridges-oracles.json examples/solana-verified-ecosystem.json)
RPC_URL="${SOLANA_RPC_URL:-https://solana-rpc.publicnode.com}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

audit_manifest() {
  local manifest="$1" out="$2" attempt
  for attempt in 1 2 3 4 5; do
    if "$BIN" audit manifest "$manifest" --rpc "$RPC_URL" --check-verified-build --format json > "$out" 2> "$TMP/audit.err"; then
      return 0
    fi
    cat "$TMP/audit.err" >&2
    if grep -q "429" "$TMP/audit.err" && [[ "$attempt" -lt 5 ]]; then
      echo "rate limited, retrying $manifest" >&2
      sleep $((attempt * 10))
      continue
    fi
    return 1
  done
  return 1
}

i=0
for m in "${MANIFESTS[@]}"; do
  if [[ "$i" -gt 0 ]]; then
    sleep 4
  fi
  echo "auditing $m" >&2
  audit_manifest "$m" "$TMP/report-$i.json"
  jq -e '.programs | length > 0' "$TMP/report-$i.json" >/dev/null
  jq --arg manifest "$m" '. + {manifest: $manifest}' "$TMP/report-$i.json" > "$TMP/wrapped-$i.json"
  i=$((i + 1))
done

UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
CST="$(TZ=America/Chicago date +%Y-%m-%dT%H:%M:%S%:z)"
CST_LABEL="$(TZ=America/Chicago date +%Z)"

mkdir -p site/data
jq -s \
  --arg utc "$UTC" --arg cst "$CST" --arg label "$CST_LABEL" \
  '
  def progs: [.[].programs[]];
  {
    schema: "rootsvm.scorecard.v1",
    site: "https://rootsvm.com",
    source: "https://github.com/JG21OX/rootsvm",
    cluster: "solana-mainnet",
    commitment: "finalized",
    generated_at: { utc: $utc, local: $cst, local_zone: $label, local_tz: "America/Chicago" },
    summary: {
      reports: length,
      programs: (progs | length),
      immutable: ([progs[] | select(.upgrade_authority.status == "immutable")] | length),
      upgradeable: ([progs[] | select(.upgrade_authority.status == "upgradeable")] | length),
      expected_hash_checked: ([progs[] | select(.expected_hash != null)] | length),
      expected_hash_matches: ([progs[] | select(.expected_hash.matched == true)] | length),
      verified_build_checked: ([progs[] | select(.verified_build != null)] | length),
      verified_build_matches: ([progs[] | select(.verified_build.status == "match")] | length),
      verified_build_mismatches: ([progs[] | select(.verified_build.status == "mismatch")] | length),
      verified_build_unverified: ([progs[] | select(.verified_build.status == "unverified")] | length),
      verified_build_unavailable: ([progs[] | select(.verified_build.status == "unavailable")] | length),
      receipts: ([progs[] | .receipt_count] | add // 0),
      post_quantum: {
        pq_ready: ([progs[] | select(.post_quantum.status == "pq_ready")] | length),
        upgrade_authority_exposed: ([progs[] | select(.post_quantum.status == "upgrade_authority_exposed")] | length),
        ecc_bytecode: ([progs[] | select(.post_quantum.status == "ecc_bytecode")] | length),
        uses_keccak_p1600: ([progs[] | select(.post_quantum.uses_keccak_p1600 == true)] | length),
        uses_sha512: ([progs[] | select(.post_quantum.uses_sha512 == true)] | length),
        immutable_ecc_locked: ([progs[] | select(.post_quantum.immutable_ecc_locked == true)] | length),
        bn254_exposed: ([progs[] | select(.post_quantum.bn254_exposed == true)] | length),
        ecc_precompile_programs: ([progs[] | select((.post_quantum.ecc_precompiles // []) | length > 0)] | length),
        ed25519_upgradeable: ([progs[] | select(.post_quantum.upgrade_authority_posture == "ed25519_upgradeable")] | length),
        pda_or_off_curve_authority: ([progs[] | select(.post_quantum.upgrade_authority_posture == "pda_or_off_curve_authority")] | length),
        immutable_authority: ([progs[] | select(.post_quantum.upgrade_authority_posture == "immutable")] | length)
      },
      warnings: ([progs[] | .warnings[] | select(.severity == "warning")] | length),
      info: ([progs[] | .warnings[] | select(.severity == "info")] | length),
      slots: [ .[] | { name: .name, slot: .slot } ]
    },
    reports: .
  }
  ' "$TMP"/wrapped-*.json > "$TMP/scorecard.json"

jq -e . "$TMP/scorecard.json" >/dev/null
mv "$TMP/scorecard.json" site/data/scorecard.json
echo "wrote site/data/scorecard.json" >&2
jq '.summary' site/data/scorecard.json
