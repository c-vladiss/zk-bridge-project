#!/usr/bin/env bash
# gen-params.sh — produce the ONE-TIME setup-ceremony bundle.
#
# Runs the heavy `export_verifier_artifacts` step once. From a single setup it
# emits the matched set:
#   - params/{nova_pp,cs_vp,cf_cs_vp,decider_pp,decider_vp}.bin
#         → the serialized prover params the relayer image bakes in + LOADs
#           (SonobeChainProver::load), so a deployed relayer never re-runs setup.
#   - contracts/src/NovaDecider.sol
#         → the on-chain verifier generated from the SAME setup (deploy this).
#   - artifacts/sample_{proof,public_inputs,calldata}.hex
#         → a real sample proof for the Foundry integration test.
#
# These three MUST come from one run: re-running setup draws fresh randomness →
# a different verifying key → the params, the verifier, and the sample proof
# would no longer match. Run on a machine with enough RAM (the GCP VM).
#
# Usage:  ./scripts/gen-params.sh

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "[gen-params] running setup → params + verifier + sample artifacts (heavy)…"
cargo test -p circuits --release -- \
    --ignored --test-threads=1 --nocapture export_verifier_artifacts

echo "[gen-params] done. Generated:"
ls -la params/*.bin contracts/src/NovaDecider.sol artifacts/sample_*.hex 2>/dev/null || true

cat <<'EOF'

Next:
  1. Bake the params into the relayer image:   docker build -t zk-bridge-relayer .
  2. Deploy contracts/src/NovaDecider.sol and wire its address into BridgeDest.
  Do NOT commit large params/*.bin to git — publish as a release asset or
  generate them into params/ at image-build time on the VM.
EOF
