#!/usr/bin/env bash
# Each Halmos check must fail when the guarded check in the real contract is broken.
set -euo pipefail
export PATH="$PATH:/home/ubuntu/.foundry/bin:/home/ubuntu/.local/bin"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
AUTH="$ROOT/contracts/src/RollingKeyAuthenticator.sol"
BACKUP="$(mktemp)"
cp "$AUTH" "$BACKUP"
restore() { cp "$BACKUP" "$AUTH"; rm -f "$BACKUP"; }
trap restore EXIT

link_artifacts() {
  local out="$ROOT/contracts/out"
  mkdir -p "$out/src" "$out/test"
  for d in "$out"/*.sol; do
    [ -d "$d" ] || continue
    base=$(basename "$d")
    ln -sfn "../$base" "$out/src/$base"
    ln -sfn "../$base" "$out/test/$base"
  done
}

echo "== honest checks =="
(cd "$ROOT/contracts" && forge build >/dev/null && link_artifacts && halmos --contract HalmosRollingTest --function check_ --solver-timeout-assertion 0)

echo "== mutation: retired id can be reused =="
AUTH="$AUTH" python3 - <<'PY'
import os
from pathlib import Path
p = Path(os.environ["AUTH"])
text = p.read_text()
old = "        if (current == RETIRED) revert RetiredId();\n"
if old not in text:
    raise SystemExit("guard not found")
p.write_text(text.replace(old, "        // mutation: retired guard removed\n", 1))
PY
set +e
(cd "$ROOT/contracts" && forge build >/dev/null && link_artifacts && halmos --contract HalmosRollingTest --function check_retiredIdRejectsReuse --solver-timeout-assertion 0)
mut=$?
set -e
restore
trap - EXIT
if [ "$mut" -eq 0 ]; then
  echo "mutation was not caught" >&2
  exit 1
fi
echo "mutation caught with exit $mut"

echo "== mutation: stranger writes the account slot =="
cp "$AUTH" "$BACKUP"
AUTH="$AUTH" python3 - <<'PY'
import os
from pathlib import Path
p = Path(os.environ["AUTH"])
text = p.read_text()
old = """        address account = msg.sender;
        if (address(frameModel) != address(0) && frameModel.inSender()) {
            // The only roll allowed inside a frame transaction is the one SENDER frame that calls
            // this authenticator from the frame model. A later roll, or a roll reached through the
            // account, is rejected.
            if (msg.sender != address(frameModel)) revert BadRoll();
            if (!_senderRollAllowed(id, next)) revert BadRoll();
            account = frameModel.txSender();
        }
        _roll(account, id, next);"""
new = """        address account = address(0xA11CE);
        _roll(account, id, next);"""
if old not in text:
    raise SystemExit("caller guard not found")
p.write_text(text.replace(old, new, 1))
PY
set +e
(cd "$ROOT/contracts" && forge build >/dev/null && link_artifacts && halmos --contract HalmosRollingTest --function check_strangerCannotOverwriteAccount --solver-timeout-assertion 0)
mut=$?
set -e
cp "$BACKUP" "$AUTH"
rm -f "$BACKUP"
if [ "$mut" -eq 0 ]; then
  echo "caller mutation was not caught" >&2
  exit 1
fi
echo "caller mutation caught with exit $mut"

echo "== mutation: slot formula uses id before account =="
cp "$AUTH" "$BACKUP"
AUTH="$AUTH" python3 - <<'PY'
import os
from pathlib import Path
p = Path(os.environ["AUTH"])
text = p.read_text()
old = "        return keccak256(abi.encode(account, id));\n"
new = "        return keccak256(abi.encode(id, account));\n"
if old not in text:
    raise SystemExit("slot formula not found")
p.write_text(text.replace(old, new, 1))
PY
set +e
(cd "$ROOT/contracts" && forge build >/dev/null && link_artifacts && halmos --contract HalmosRollingTest --function check_slotIsKeccakAccountId --solver-timeout-assertion 0)
mut=$?
set -e
cp "$BACKUP" "$AUTH"
rm -f "$BACKUP"
if [ "$mut" -eq 0 ]; then
  echo "slot mutation was not caught" >&2
  exit 1
fi
echo "slot mutation caught with exit $mut"
