/**
 * ERC-8593 wallet rules for this prototype.
 *
 * The signed digest matches the account: keccak256(abi.encode(...)).
 * Canonical equivalence is byte equality of that digest. A fee bump that changes
 * maxFeePerGas is a different message and consumes another leaf of the same sequence.
 *
 * Rule 16: each device owns the leaves where leaf % deviceCount === deviceId.
 * The recovery budget of 16 is partitioned the same way, so devices that share one
 * recovery key cannot together spend more than that budget.
 * A second copy of the same state, a generation mismatch, or a held lock refuses a new signature.
 */
import { bytesToHex, hexToBytes, keccak256, type Hex } from "./bytes.ts";
import { keyRoot, leafSeeds, recoverySeed, ZERO_ADDRESS } from "./derive.ts";
import { forsPk, forsSign, pubSeed, RECOVERY_BUDGET, SIGNATURES_PER_KEY, treeSign } from "./hashsig.ts";
import {
  acquireLock,
  emptyState,
  loadState,
  markRestored,
  recordKey,
  releaseLock,
  saveState,
  stateNeedsRecovery,
  type WalletState,
} from "./store.ts";

export type CallAction = {
  kind: "call";
  chainId: bigint;
  account: string;
  sequence: bigint;
  to: string;
  value: bigint;
  data: Hex;
  nextKey: Hex;
  gasFloor: bigint;
  maxFeePerGas: bigint;
};

export type CancelAction = {
  kind: "cancel";
  chainId: bigint;
  account: string;
  sequence: bigint;
  nextKey: Hex;
  maxFeePerGas: bigint;
};

export type Action = CallAction | CancelAction;

export class WalletError extends Error {}

function word(n: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let v = n;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function addrWord(a: string): Uint8Array {
  const h = a.toLowerCase().replace(/^0x/, "");
  if (h.length !== 40) throw new WalletError("bad address");
  const out = new Uint8Array(32);
  for (let i = 0; i < 20; i++) out[12 + i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function abiEncode(words: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(words.length * 32);
  words.forEach((w, i) => {
    if (w.length !== 32) throw new WalletError("abi word");
    out.set(w, i * 32);
  });
  return out;
}

function cloneState(state: WalletState): WalletState {
  return JSON.parse(JSON.stringify(state)) as WalletState;
}

const CALL_TAG = keccak256(new TextEncoder().encode("RollingAccount.call"));
const CANCEL_TAG = keccak256(new TextEncoder().encode("RollingAccount.cancel"));
const RECOVER_TAG = keccak256(new TextEncoder().encode("RollingAccount.recover"));

/** On-chain digest. This is both the signed message and the canonical equivalence key. */
export function actionDigest(action: Action): Uint8Array {
  if (action.kind === "call") {
    return keccak256(
      abiEncode([
        CALL_TAG,
        word(action.chainId),
        addrWord(action.account),
        word(action.sequence),
        addrWord(action.to),
        word(action.value),
        keccak256(hexToBytes(action.data)),
        hexToBytes(action.nextKey),
        word(action.gasFloor),
        word(action.maxFeePerGas),
      ]),
    );
  }
  return keccak256(
    abiEncode([CANCEL_TAG, word(action.chainId), addrWord(action.account), word(action.sequence), hexToBytes(action.nextKey), word(action.maxFeePerGas)]),
  );
}

export function recoverDigest(chainId: bigint, account: string, sequence: bigint, newKey: Hex): Uint8Array {
  return keccak256(abiEncode([RECOVER_TAG, word(chainId), addrWord(account), word(sequence), hexToBytes(newKey)]));
}

export type WalletOptions = {
  fresh?: boolean;
  deviceId?: number;
  deviceCount?: number;
  /** A restored backup is a second copy of the state. It must recover before signing. */
  backup?: boolean;
};

/** Split the shared recovery budget so devices together cannot exceed RECOVERY_BUDGET. */
export function deviceRecoveryLimit(deviceId: number, deviceCount: number): number {
  const base = Math.floor(RECOVERY_BUDGET / deviceCount);
  const extra = RECOVERY_BUDGET % deviceCount;
  return base + (deviceId < extra ? 1 : 0);
}

export class Wallet {
  readonly master: Uint8Array;
  readonly recoveryMaster: Uint8Array;
  readonly statePath: string;
  readonly deviceId: number;
  readonly deviceCount: number;
  state: WalletState;

  constructor(master: Uint8Array, recoveryMaster: Uint8Array, statePath: string, opts: WalletOptions = {}) {
    if (master.length !== 32 || recoveryMaster.length !== 32) throw new WalletError("seeds must be 32 bytes");
    const deviceCount = opts.deviceCount ?? 1;
    const deviceId = opts.deviceId ?? 0;
    if (!Number.isInteger(deviceCount) || deviceCount < 1 || deviceCount > SIGNATURES_PER_KEY) {
      throw new WalletError("deviceCount must be between 1 and signaturesPerKey");
    }
    if (!Number.isInteger(deviceId) || deviceId < 0 || deviceId >= deviceCount) {
      throw new WalletError("deviceId is outside deviceCount");
    }
    this.master = master;
    this.recoveryMaster = recoveryMaster;
    this.statePath = statePath;
    this.deviceId = deviceId;
    this.deviceCount = deviceCount;
    const loaded = loadState(statePath);
    if (loaded === null) {
      this.state = emptyState(statePath, deviceId, deviceCount);
      if (opts.fresh !== true) markRestored(this.state);
      saveState(statePath, this.state);
    } else {
      if (loaded.deviceId !== deviceId || loaded.deviceCount !== deviceCount) {
        throw new WalletError("state belongs to another device");
      }
      this.state = loaded;
      // A live reload of an already restored state keeps per-account recovery flags.
      // Marking every record again would undo a recovery that already finished.
      if (opts.backup === true || stateNeedsRecovery(statePath, loaded)) {
        markRestored(this.state);
        saveState(statePath, this.state);
      }
    }
  }

  private recoveryLimit(): number {
    return deviceRecoveryLimit(this.deviceId, this.deviceCount);
  }

  recoveryPublicKey(): Hex {
    return bytesToHex(forsPk(recoverySeed(this.recoveryMaster)));
  }

  expectedKey(chainId: bigint, account: string, sequence: bigint): Hex {
    if (sequence === 0n) return bytesToHex(keyRoot(this.master, chainId, null, 0n));
    return bytesToHex(keyRoot(this.master, chainId, account, sequence));
  }

  private ownedLeaves(): number[] {
    const leaves: number[] = [];
    for (let leaf = 0; leaf < SIGNATURES_PER_KEY; leaf++) {
      if (leaf % this.deviceCount === this.deviceId) leaves.push(leaf);
    }
    return leaves;
  }

  sign(action: Action, keyChainId: bigint, chainSequence: bigint, chainKey: Hex): { signature: Hex; leaf: number; digest: Hex } {
    acquireLock(this.statePath);
    try {
      return this.signLocked(action, keyChainId, chainSequence, chainKey);
    } finally {
      releaseLock(this.statePath);
    }
  }

  private signLocked(action: Action, keyChainId: bigint, chainSequence: bigint, chainKey: Hex): { signature: Hex; leaf: number; digest: Hex } {
    const disk = loadState(this.statePath);
    if (disk) this.state = disk;
    if (keyChainId !== action.chainId) {
      throw new WalletError("one-time key refused: key was derived for another chain");
    }
    const next = cloneState(this.state);
    const rec = recordKey(next, action.chainId, action.account);
    if (chainSequence < BigInt(rec.sequence)) {
      throw new WalletError("chain is behind the wallet record");
    }
    if (chainSequence > BigInt(rec.sequence)) {
      rec.sequence = chainSequence.toString();
      rec.signed = [];
    }
    if (chainSequence !== action.sequence) throw new WalletError("sequence does not match the chain");
    const expected = this.expectedKey(action.chainId, action.account, action.sequence);
    if (expected.toLowerCase() !== chainKey.toLowerCase()) {
      throw new WalletError("key in force is not one this wallet can derive");
    }

    const digestBytes = actionDigest(action);
    const digest = bytesToHex(digestBytes);
    if (rec.needsRecovery || (disk !== null && stateNeedsRecovery(this.statePath, disk))) {
      throw new WalletError("restored wallet must recover before signing");
    }
    if (rec.sequence === action.sequence.toString()) {
      const existing = rec.signed.find((s) => s.message === digest);
      if (existing) return { signature: existing.signature as Hex, leaf: existing.leaf, digest };
    } else {
      rec.sequence = action.sequence.toString();
      rec.signed = [];
    }

    const used = new Set(rec.signed.map((s) => s.leaf));
    const leaf = this.ownedLeaves().find((candidate) => !used.has(candidate));
    if (leaf === undefined) {
      throw new WalletError("signaturesPerKey exhausted; recover");
    }
    const seeds = leafSeeds(this.master, action.chainId, action.sequence === 0n ? null : action.account, action.sequence);
    const hint = action.sequence === 0n ? ZERO_ADDRESS : action.account;
    const signature = bytesToHex(treeSign(seeds, pubSeed(action.chainId, hint), leaf, digestBytes));

    rec.signed.push({ message: digest, leaf, signature });
    saveState(this.statePath, next);
    this.state = next;
    return { signature, leaf, digest };
  }

  recover(chainId: bigint, account: string, sequence: bigint, newKey: Hex): Hex {
    acquireLock(this.statePath);
    try {
      const disk = loadState(this.statePath);
      if (disk) this.state = disk;
      const digest = bytesToHex(recoverDigest(chainId, account, sequence, newKey));
      const prior = this.state.recoveries.find((r) => r.message === digest);
      if (prior) return prior.signature as Hex;
      if (this.state.recoveriesUsed >= this.recoveryLimit()) {
        throw new WalletError("shared recovery budget exhausted");
      }
      const next = cloneState(this.state);
      const sig = bytesToHex(forsSign(recoverySeed(this.recoveryMaster), hexToBytes(digest)));
      next.recoveriesUsed += 1;
      next.recoveries.push({ message: digest, signature: sig, chainId: chainId.toString(), account: account.toLowerCase() });
      const rec = recordKey(next, chainId, account);
      rec.needsRecovery = false;
      rec.sequence = (sequence + 1n).toString();
      rec.signed = [];
      saveState(this.statePath, next);
      this.state = next;
      return sig as Hex;
    } finally {
      releaseLock(this.statePath);
    }
  }

  /** Recovery signatures spent on every chain count against one budget. */
  noteForeignRecovery(): void {
    acquireLock(this.statePath);
    try {
      if (this.state.recoveriesUsed >= this.recoveryLimit()) throw new WalletError("shared recovery budget exhausted");
      const next = cloneState(this.state);
      next.recoveriesUsed += 1;
      saveState(this.statePath, next);
      this.state = next;
    } finally {
      releaseLock(this.statePath);
    }
  }
}
