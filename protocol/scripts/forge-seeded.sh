#!/usr/bin/env bash
# Run Foundry with the fuzz seed set to the current commit SHA.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/contracts"
if seed="$(git -C "$ROOT/.." rev-parse HEAD 2>/dev/null)"; then
  export FOUNDRY_FUZZ_SEED="0x${seed}"
else
  export FOUNDRY_FUZZ_SEED="0x0000000000000000000000000000000000000000000000000000000000008593"
fi
echo "FOUNDRY_FUZZ_SEED=${FOUNDRY_FUZZ_SEED}" >&2
exec forge "$@"
