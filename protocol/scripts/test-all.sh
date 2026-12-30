#!/usr/bin/env bash
# One command for the local suite: vectors, Foundry, TypeScript, and Halmos mutations.
# Anvil recovery and the two-chain demo are separate because they start local chains.
set -euo pipefail
export PATH="$PATH:/home/ubuntu/.foundry/bin:/home/ubuntu/.local/bin"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

echo "== vectors =="
(cd "$ROOT/sdk" && npx tsx ../scripts/write-vectors.ts)

echo "== foundry =="
bash "$ROOT/scripts/forge-seeded.sh" test -vv

echo "== typescript =="
(cd "$ROOT/sdk" && npm test && npm run typecheck)

echo "== halmos mutations =="
bash "$ROOT/scripts/halmos-mutation.sh"

echo "test-all: ok"
