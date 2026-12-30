# Multi-chain rolling one-time keys for stealth accounts

Research prototype. Code lives under `protocol/`.

This repository implements ERC-8593 rolling one-time keys across two local chains. The key in force is stored by an EIP-8571 authenticator at `keccak256(abi.encode(account, id))`. A CREATE2 factory deploys and recovers an address that was funded on the wrong chain. A TypeScript wallet keeps one record per chain id and account, refuses to reuse a one-time key, and tracks one recovery budget per recovery seed.

A stealth receive address is the CREATE2 address of a rolling account. The spend and recovery secrets for that account come only from recipient-only slot masters. The hybrid payment secret is a viewing tag. The sender receives a public one-time commitment from the recipient and cannot spend or recover from the material the sender already knows. A normal spend of that account is authorized only by the rolling hash-based key.

Spending on Ethereum mainnet is not post-quantum in this prototype. Nothing here was deployed to a public network.

## Sources

- ERC-8593 draft, Artem Martiukhin (`@artemmartyhin`, `martiukhin` on Ethereum Magicians), assigned on [ethereum/ERCs pull request 2440](https://github.com/ethereum/ERCs/pull/2440). Spec text read from branch `rolling-one-time-keys`. The draft is not merged.
- Discussion: [ERC-8593: Accounts with Rolling One-Time Keys](https://ethereum-magicians.org/t/erc-8593-accounts-with-rolling-one-time-keys/31026), posts 1 through 6. Multi-chain reuse, deploy-and-recover, the shared recovery budget, and the two-accounts-on-one-chain case were raised by douglasborthwick-cry and accepted into the draft by martiukhin. MconnectDAO commented on the same thread.
- [EIP-8571](https://eips.ethereum.org/EIPS/eip-8571), Minimal Ethereum Keystore. Associated-storage authenticator discussion: [thread 30902](https://ethereum-magicians.org/t/eip-8571-minimal-ethereum-keystore/30902), posts 11 through 18, including martiukhin, oxshaman, and siriusthemaster.
- [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141) frame transactions. `VERIFY` is read-only. This prototype models that split locally.
- Reference implementation and its published measurements: [artemmartyhin/rolling-xmss](https://github.com/artemmartyhin/rolling-xmss). Those measurements are not repeated here.
- Prior local work reused as design input, not copied as a dependency: stealth epoch layout from the earlier EIP-8571 stealth keystore prototype, and crash-safe used-key recording from the earlier stateless stealth signer prototype.
- Gas griefing note on a missing gas floor: Zealynx, cited in the ERC-8593 security considerations.
- Stealth addressing follows the published ERC-5564 dual-key stealth address pattern and the earlier DKSAP construction: the sender and the recipient compute a shared secret, and the recipient scans with a viewing key. Those schemes tweak a secp256k1 public key. A hash-based public key has no such non-interactive tweak, so this prototype uses a recipient-precomputed one-time public commitment instead.

## Spend path

The normal spend is `Wallet.sign` followed by `account.execute`. The account accepts that call only when the tree signature recovers to the rolling key in force. The next key is inside the signed digest. The key rolls before the external call.

secp256k1 remains in these places:

- Viewing. The recipient viewing key and the sender key for that payment do ECDH. That classical shared secret is mixed with the ML-KEM secret.
- The outer Ethereum transaction. A secp256k1 externally owned account pays gas and submits `execute`, `recover`, or `deployAndRecover`.
- The meta-address wire format still carries a secp256k1 spending public key so the encoding stays readable. That public key does not authorize a spend.

The spending private key is still derived, and it is unused for authorization.

## Stealth commitments

`prepareReceive` derives a slot from the recipient master alone and returns the public first key, the public recovery key, and the CREATE2 address. The sender calls `derivePayment` with that commitment. The hybrid secret of secp256k1 ECDH and ML-KEM produces only the view tag. `scanPayment` checks the view tag, then recomputes slots 0 through 31 from the recipient keys and matches the receive address.

Interactivity: the sender cannot compute the receive address from the meta-address alone. The recipient must hand over an unused commitment first.

Linkability: a published pool of commitments links those addresses to the recipient before payment. A commitment handed only to one sender does not publish that link. Reusing a slot links the payments that share it. The scan window of 32 lets a wallet recover from keys alone after empty state, and a payment must use a slot in that window.

The test `everything the sender knows is insufficient to spend or recover` rebuilds the hybrid secret from the sender key and the public meta-address, derives the old payment-secret masters from that secret, and checks that those masters do not match the commitment and cannot produce a spend or recovery signature for it.

## Where this follows the spec rather than the short brief

- Rule 17 puts the chain id in every key derivation. The account address is included only after the address is known. The initial key, which the CREATE2 address depends on, is derived from the chain id alone.
- A wallet that derives per chain gets a different address on each chain. The address made for chain A can still be created on chain B with chain A's initial key. That initial key must not sign on chain B. `deployAndRecover` creates the account and recovers it to a key derived for chain B and that address.
- The CREATE2 salt does not include the chain id.
- `13031` in the EIP-8571 thread is ethereum/EIPs pull request 13031. It is not an EIP number.
- The 572-byte signature size and the published `rolling-xmss` gas figures belong to that project. They are not measurements of this repository.
- `signaturesPerKey` is 4, one leaf of the height-2 tree. The signed digest includes `maxFeePerGas`, so a fee bump is a different message and uses another leaf.
- An account can count only its own recoveries. The shared budget across chains is a wallet counter. Each account also stops at `recoveryBudget`.
- Rule 16 gives each device its own one-time leaves. The same device split partitions the recovery budget of 16, so two devices opened with `deviceCount` 2 can spend 8 recoveries each. A wallet opened as the only device can still spend 16 on its own. The partition holds when every device uses the same `deviceCount` and a distinct `deviceId`.

## Signature size and scheme parameters

The spend scheme is WOTS+ with `w = 16`, `n = 32`, and Keccak-256. RFC 8391 lengths give 67 chains. Each chain value is 32 bytes, so the WOTS+ signature is 2144 bytes. The tree signature is `1 + 2144 + 64 = 2209` bytes: one leaf index, the WOTS+ signature, and two Merkle siblings.

`rolling-xmss` `l1` publishes a 572-byte tree signature for a different scheme: 16-byte truncated hash values, target-sum Winternitz chains, and a randomizer. This prototype keeps the 32-byte WOTS+ layout. Aligning with the truncated scheme would change the hash width, the signature encoding, and the security reading. That is a different verifier, not a smaller encoding of this one.

The recovery scheme is FORS with `K = 16`, `A = 12`, and `n = 32`. The signature is `16 * (32 + 12 * 32) = 6656` bytes. `rolling-xmss` FORS is 3352 bytes because it uses 16-byte values and a randomizer. This prototype aligns `K` and `A` with that reference and keeps 32-byte Keccak-256 values.

The stated recovery security level is 128 classical bits under the coverage formula `(1 - (1 - 2^-A)^q)^K`, with the hash modelled as random. At `q = 16` that formula gives 128.0423 classical bits. The same exponent halved is the Grover reading, 64.0211 bits. At `q = 17` the classical figure falls to 126.6457 bits. `recoveryBudget` is 16, the last recovery count that stays at or above 128 classical bits under that formula. The account refuses the 17th recovery. This is the coverage formula used by `rolling-xmss` for the same `K` and `A`. It is not a reviewed proof of this 32-byte instantiation.

The spend key is a tree of 4 WOTS+ keys. Each WOTS+ key is one-time. The 128-bit figure above is the recovery budget reading, not a claim that one WOTS+ signature has 128-bit quantum security.

## ERC-8593 conformance

| Rule | Code | Test |
|---|---|---|
| 1. Next key is signed | `RollingAccount.callDigest`, `DirectStorageAccount.callDigest` | `test_wrongNextKeyIsRejected` |
| 2. Message binds chain, account, sequence, and action tag | `callDigest`, `cancelDigest`, `recoverDigest` | `test_callSignatureDoesNotVerifyAsRecoveryOrCancel`, `test_signatureForAnotherAccountIsRejected`, `test_chainBRejectsChainAFirstKey` |
| 3. Accepting rolls before the external call. Read-only validation requires a roll that later failure cannot undo. The frame signature covers the full frame list | `RollingAccount._accept`, `frameCallDigest`, `FrameModel`, `RollingKeyAuthenticator.authenticateTransaction` | `test_executeRollsAndFailedCallStillRolls`, `test_framePathRequiresSenderRoll`, `test_framePathRejectsRollOfUnsignedNextKey`, `test_extraSenderRollCannotReplaceTheSignedKey` |
| 4. A failed call still rolls. A missed gas floor reverts and leaves the key unchanged | `execute`, `relay` | `test_executeRollsAndFailedCallStillRolls`, `test_gasFloorRevertLeavesKeyUnchanged`, `test_failedRelayKeepsRolledKey` |
| 5. The rolling key does not answer ERC-1271 or a bare hash | `isValidSignature`, `RollingKeyAuthenticator.authenticate` | `test_erc1271RefusesRollingKey` |
| 6. A one-time key is bound to its sequence | leaf derivation in `derive.ts` and `Signer` | `test_replayOfRolledKeyIsRejected` |
| 7. Recovery is stateless and not weaker than the rolling key in the stated reading | `Fors.verify`, `recoveryScheme` | `test_recoverInstallsNewKey` |
| 8. `recover` checks `recoverDigest`, anyone may send it, sequence increases | `RollingAccount.recover` | `test_recoverInstallsNewKey`, `test_thirdPartyMaySubmitAValidDeployAndRecover`, `test_recoveryReplayIsRejected` |
| 9. `recoveryBudget` is the last count that stays at the stated level | `RECOVERY_BUDGET = 16` | `test_accountRecoveryBudgetStopsAtConfiguredLimit` |
| 10. Recovery secret is separate from the rolling secret | `Wallet` takes two seeds. Stealth derives `rollingMaster` and `recoveryMaster` separately | `test_foreignRecoverySignatureRejected`, wallet budget test |
| 11. Write before release | `saveState` before `sign` returns | `a failed state write does not release a signature` |
| 12. Same message, same signature | `Wallet.sign` | `same message returns the same signature and a fee bump uses another leaf` |
| 13. Different message, different one-time key | `Wallet.sign` | same wallet test, and the fifth distinct message is refused |
| 14. Chain is the counter, kept per chain id and account | `Wallet.sign` | `wallet refuses to sign when the chain is behind its record`, `chain B refuses a key derived for chain A` |
| 15. Restored wallet recovers before signing. Recovery of one account leaves the other accounts, including accounts discovered later, waiting for their own recovery | `Wallet` constructor, `needsRecovery`, `markRestored` | `restored wallet refuses to sign until recovery`, `recovering one account after a backup does not unlock another account` |
| 16. One signer per one-time key. Devices get their own leaves and a partition of the recovery budget | `ownedLeaves`, `deviceRecoveryLimit`, state lock, path and generation checks | `two devices own different leaves of the same sequence`, `two devices cannot spend more than the shared recovery budget`, lock, copy, and stale-backup tests |
| 17. Chain id in every derivation. Account address once known. Foreign first key must not sign | `derive.ts`, `deployAndRecover` | `test_deployAndRecoverOnSecondChainId`, two-chain demo |

## Attack review

- Front-running deployment on chain B creates the account with chain A's first key. The owner still recovers. A bad `deployAndRecover` signature reverts the deployment in the same call. Tests: `test_frontRunDeployOnChainBStillRecovers`, `test_deployAndRecoverRejectsBadSignatureAndKeepsFirstKey`.
- A third party can write only its own authenticator slot. `initialize` is factory-only. A forged recovery signature is rejected. Test: `test_thirdPartyCannotInstallAKey`.
- Recovery replay fails because the digest includes the sequence. A recovery signature made for another chain id is rejected. Tests: `test_recoveryReplayIsRejected`, `test_replayedDeployAndRecoverAfterSuccessFails`, `test_recoverySignatureFromAnotherChainIsRejected`.
- A reorg that undoes a roll restores the previous key, and the published signature is valid again for the same message. The wallet refuses because the chain is behind its record, including for that stored signature. Tests: `test_reorgThatUndoesARollRestoresThePreviousKey`, `a reorg that puts the chain behind refuses even the stored signature`.
- A dropped transaction is resent with the stored signature. A replacement with a new fee uses another leaf. Tests: dropped and replaced transaction cases.
- Concurrent signers: a held lock refuses a second signer. A copied state file must recover. Test: lock and copy cases.
- A crash between signing and persisting does not release a signature, because the durable write happens first. Test: failed state write.
- A stale backup restored with both the state file and the sidecar looks live. Opening it with `backup: true` forces recovery. A complete restore without that flag is not detectable from the files alone. Recovering one account clears only that account. Another account, and an account discovered after the restore, still refuse to sign until they recover.
- After a signed `SENDER` roll, an extra `SENDER` frame that calls `authenticator.roll` cannot replace the key. The signed digest includes the full frame list, and the authenticator accepts only the first roll frame that comes from the frame model. A recovery call reached through the account during a `SENDER` frame is rejected. Tests: `test_extraSenderRollCannotReplaceTheSignedKey`, `test_accountCannotRollThroughASenderFrame`.
- The sender of a stealth payment knows the meta-address, the sender key, the announcement, and the public commitment. That material does not yield the slot masters. Test: `everything the sender knows is insufficient to spend or recover`.

## Measured numbers

These numbers were measured in this repository. They are not the `rolling-xmss` figures.

Identical inputs, 20 runs, median:

| Measurement | Median gas |
|---|---|
| Associated-storage VERIFY execution, `FrameModel.runVerify` | 189497 |
| Direct-storage `verifySpend` | 125991 |

Same call shape, 20 fresh accounts, median:

| Measurement | Median gas |
|---|---|
| Associated-storage `execute` | 211539 |
| Direct-storage `execute` | 199956 |
| Direct-storage `verifySpend` | 115327 |
| Associated-storage VERIFY execution | 191282 |

One breakdown run, Foundry `gasleft` delta:

| Step | Gas |
|---|---|
| `callDigest` | 7779 |
| `authenticator.keyOf` | 11344 |
| Inner `ping` | 24092 |
| Associated-storage `execute` | 210261 |
| Direct-storage `execute` | 208900 |

The tree recover figure printed by the gas test copies the signature into memory inside the test contract. The VERIFY and `verifySpend` numbers above use calldata and are the verification measurements.

EIP-8141 `MAX_VERIFY_GAS` is 100000 execution gas. Intrinsic gas and frame data cost do not count toward that limit. Both measured verification paths exceed 100000: associated VERIFY execution median 189497, direct `verifySpend` median 125991. Verification does not fit `MAX_VERIFY_GAS`. The associated VERIFY median includes hashing the modeled frame list.

The public-mempool VERIFY rules also reject a frame that reads storage outside `tx.sender` or calls anything other than a permitted precompile. The associated-storage VERIFY path reads the authenticator and the keystore, so it fails that rule even apart from gas. Direct storage keeps the key on the account, and the measured check is still above 100000.

Anvil receipt `gasUsed` from the two-chain demo, one `execute` each:

| Layout | Receipt gasUsed |
|---|---|
| Associated storage | 201236 |
| Direct storage | 198200 |

The Foundry delta and the anvil receipt measure different things. The receipt includes intrinsic transaction gas and calldata cost. These runs do not support a general claim that one storage layout is cheaper.

Two-chain demo: chain A address equals the chain B address `0xeE11AaC5f3EB5999f10D9A887349D592766c980A`. One ether was recovered on chain B.

Fork recovery: mainnet state from `https://ethereum.publicnode.com`, local fork chain id 1, start block 26742895, 2008 blocks mined in batches of 50. Empty-state recovery installed the derived key. The scanned stealth account was spent with the rolling key. A foreign recovery key and a foreign viewing key were rejected. The recovered account was `0x84787d93f7bfc8ADD05A7fe0c1bedF815e434FF9`. The stealth receive address was `0xd0cf7f2822b9fc4a7f1eb4d98981b00e1125fc52`.

## Tests

One command:

```bash
bash protocol/scripts/test-all.sh
```

That command writes the JSON vectors, runs Foundry, runs the TypeScript tests, and runs the Halmos mutations.

- Foundry: 37 tests passed. That count is 30 unit tests, 2 fuzz tests at 256 runs, 1 invariant test at 64 runs and depth 32, 3 gas tests, and 1 vector test. The fuzz seed is the git commit SHA, via `protocol/scripts/forge-seeded.sh`.
- Halmos: 3 checks passed. Each check calls `RollingKeyAuthenticator`. Each check has its own mutation: retired-id reuse, stranger slot write, and a slot formula that hashes `id` before `account`. `protocol/scripts/halmos-mutation.sh` runs all three and restores the source.
- Slither: 49 findings. The two `write-after-write` findings on `FrameModel._locked` are suppressed. Each one is the lock release after `run` or `runVerify` returns, and the matching acquire is the write immediately above. High findings remain for `arbitrary-send-eth` on `execute`, because the signed destination is the point of the call, and for `reentrancy-eth` on `FrameModel`, because state is written after the frame calls. `run` and `runVerify` take a lock that rejects reentry. Other findings reviewed: `missing-zero-check` on constructors and on the signed call destination, `calls-loop` in the frame model and in the frame-list hash, `reentrancy-benign`, `reentrancy-events`, assembly, low-level calls, missing inheritance, too-many-digits, and cache-array-length. Contract spend authorization was not changed to silence a detector. `slither --fail-high` exits nonzero because of the high findings above.
- TypeScript: 26 tests passed, and `tsc` passed.
- JSON vectors: `protocol/contracts/test/vectors/erc8593.json`. Foundry and TypeScript both check them.

Negative cases covered: chain B rejects chain A's initial key; a rolled key cannot be replayed; a frame transaction without the `SENDER` `roll` is rejected; an extra `SENDER` roll cannot replace the signed key; a retired id cannot be reused; a fifth distinct message is refused; the recovery budget stops at 16; two devices with `deviceCount` 2 stop at 8 recoveries each; a foreign recovery key is rejected; a foreign stealth viewing key does not match the payment; the sender cannot spend or recover a stealth account from the payment secret.

## Run

```bash
bash protocol/scripts/test-all.sh
cd protocol/sdk
npx tsx ../scripts/two-chain-demo.ts
npx tsx ../scripts/anvil-recovery.ts
```

`anvil-recovery.ts` forks `MAINNET_RPC`, default `https://ethereum.publicnode.com`, sets the local chain id to 1, and sends nothing to that RPC. Set `SKIP_FORK=1` only for a local chain with no mainnet state. `https://ethereum.publicnode.com` refused an archive log query from block 0, so the recovery script reads logs only from the fork start block.

## What proofs and tests do not cover

- EIP-8141 execution is a Foundry model in `FrameModel`. It is not a client, not a devnet, and not a mempool. `VERIFY` is a `staticcall`. A `SENDER` frame is a call from the model, and the authenticator maps that call back to the modeled sender. A failed relay frame does not undo an earlier roll frame. The ordinary `execute` path does revert the whole transaction when the gas floor is missed.
- The optional helper in `protocol/sdk/src/frames.ts` records a frame layout. It does not encode a live frame transaction and it does not broadcast.
- `ReferenceKeystore` is a local test double. EIP-8571 leaves the canonical keystore address TBD.
- Halmos checks the authenticator slot rules. They do not symbolically verify WOTS+, the Merkle tree, or FORS.
- The account checks that a tree signature recovers to the key in force. It cannot see whether the wallet reused a WOTS+ leaf. Leaf reuse is a wallet rule.
- The FORS coverage formula is a random-oracle reading of `K` and `A`. It is not a reviewed proof of this 32-byte instantiation. The Grover half of that reading is 64 bits at the budget edge.
- A complete backup that restores both the state file and the sidecar cannot be distinguished from live state unless the wallet is opened with `backup: true`.
- The wallet signing function does not itself read the chain. The caller must pass the `keyState` it read.
- After a reorg that undoes a roll, the draft tells the wallet to refuse. It does not say how the wallet resumes except by recovery.
- Rule 9 requires `recoveryBudget` to be the count after which the scheme falls below its stated security level. The interface does not require the account to publish that level.
- ERC-4337 user operations are not implemented.
- Viewing still uses secp256k1 ECDH. The outer transaction is still a secp256k1 Ethereum transaction. Mainnet spending is not post-quantum.
- Stealth payment needs a recipient commitment before the sender can pay. A published commitment pool links those addresses to the recipient. Reusing a slot links the payments that share it. Scanning covers slots 0 through 31.
- The recovery budget partition assumes every device is opened with the same `deviceCount` and a distinct `deviceId`. Two wallets both opened as the only device can each produce 16 recovery signatures. The account still refuses the 17th recovery on chain.
- The recovery test forks mainnet state onto a local anvil with chain id 1. It does not show that a public client accepts these transactions.
- Slither and the unit tests are not a review of the hash-based parameters.
- No measurement here was taken on a public network.
- Verification does not fit EIP-8141 `MAX_VERIFY_GAS`.

## License

MIT. See `LICENSE`.
