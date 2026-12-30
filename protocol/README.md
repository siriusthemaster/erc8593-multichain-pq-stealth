# Protocol

Contracts are in `contracts/`. The wallet, derivation, and stealth helpers are in `sdk/`. Scripts are in `scripts/`.

The top-level README states the sources, the spend path, the conformance table, the measured numbers, and the section "What proofs and tests do not cover".

Frame execution in `contracts/src/FrameModel.sol` is a local model of EIP-8141 `VERIFY` and `SENDER` frames. It is not a client.

One local suite:

```bash
bash scripts/test-all.sh
```
