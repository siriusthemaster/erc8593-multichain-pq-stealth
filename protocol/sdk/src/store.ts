/**
 * Crash-safe wallet state. A one-time key is recorded as used, and the write is durable,
 * before the signature is returned.
 *
 * Rule 16 support:
 * - an exclusive lock stops two processes signing the same state file at once
 * - the state records its path, device id, and generation
 * - a sidecar holds the generation that was last committed
 * - a copy opened from another path, or a state whose generation does not match the sidecar,
 *   is treated as a stale or second copy and must recover before a new signature
 */
import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname } from "node:path";

export type SignedRecord = {
  message: string;
  leaf: number;
  signature: string;
};

export type RecoveryRecord = {
  message: string;
  signature: string;
  chainId: string;
  account: string;
};

export type AccountRecord = {
  chainId: string;
  account: string;
  sequence: string;
  signed: SignedRecord[];
  needsRecovery: boolean;
};

export type WalletState = {
  version: 3;
  path: string;
  deviceId: number;
  deviceCount: number;
  generation: number;
  /** Set when this state was restored. Accounts discovered later still need recovery. */
  restored: boolean;
  records: AccountRecord[];
  recoveriesUsed: number;
  recoveries: RecoveryRecord[];
};

export function emptyState(path: string, deviceId: number, deviceCount: number): WalletState {
  return {
    version: 3,
    path,
    deviceId,
    deviceCount,
    generation: 1,
    restored: false,
    records: [],
    recoveriesUsed: 0,
    recoveries: [],
  };
}

export function markRestored(state: WalletState): void {
  state.restored = true;
  for (const rec of state.records) rec.needsRecovery = true;
}

export function loadState(path: string): WalletState | null {
  try {
    const raw = readFileSync(path, "utf8");
    const parsed = JSON.parse(raw) as WalletState;
    if (parsed.version !== 3 || !Array.isArray(parsed.records) || !Array.isArray(parsed.recoveries)) {
      throw new Error("bad state");
    }
    if (typeof parsed.restored !== "boolean") throw new Error("bad state");
    return parsed;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw err;
  }
}

function sidecarPath(path: string): string {
  return path + ".live";
}

export function readSidecar(path: string): number | null {
  try {
    const raw = readFileSync(sidecarPath(path), "utf8").trim();
    const n = Number(raw);
    if (!Number.isInteger(n) || n < 1) return null;
    return n;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw err;
  }
}

function fsyncPath(path: string): void {
  const fd = openSync(path, "r");
  fsyncSync(fd);
  closeSync(fd);
}

export function saveState(path: string, state: WalletState): void {
  mkdirSync(dirname(path), { recursive: true });
  state.generation += 1;
  const tmp = path + ".tmp";
  writeFileSync(tmp, JSON.stringify(state));
  fsyncPath(tmp);
  renameSync(tmp, path);
  fsyncPath(dirname(path));
  const sideTmp = sidecarPath(path) + ".tmp";
  writeFileSync(sideTmp, String(state.generation));
  fsyncPath(sideTmp);
  renameSync(sideTmp, sidecarPath(path));
  fsyncPath(dirname(path));
}

export function stateNeedsRecovery(path: string, state: WalletState): boolean {
  if (state.path !== path) return true;
  const live = readSidecar(path);
  if (live === null || live !== state.generation) return true;
  return false;
}

function lockPath(path: string): string {
  return path + ".lock";
}

function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

/** Take the state lock. A lock left by a dead process is replaced. */
export function acquireLock(path: string): void {
  mkdirSync(dirname(path), { recursive: true });
  const lock = lockPath(path);
  try {
    const fd = openSync(lock, "wx");
    writeFileSync(fd, String(process.pid));
    fsyncSync(fd);
    closeSync(fd);
    return;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
  }
  let holder = 0;
  try {
    holder = Number(readFileSync(lock, "utf8").trim());
  } catch {
    holder = 0;
  }
  if (holder > 0 && pidAlive(holder)) {
    throw new Error("another signer holds this state");
  }
  unlinkSync(lock);
  const fd = openSync(lock, "wx");
  writeFileSync(fd, String(process.pid));
  fsyncSync(fd);
  closeSync(fd);
}

export function releaseLock(path: string): void {
  const lock = lockPath(path);
  if (!existsSync(lock)) return;
  try {
    const holder = Number(readFileSync(lock, "utf8").trim());
    if (holder === process.pid) unlinkSync(lock);
  } catch {
    // The lock is already gone.
  }
}

export function recordKey(state: WalletState, chainId: bigint, account: string): AccountRecord {
  const id = chainId.toString();
  const acct = account.toLowerCase();
  let rec = state.records.find((r) => r.chainId === id && r.account === acct);
  if (!rec) {
    rec = { chainId: id, account: acct, sequence: "0", signed: [], needsRecovery: state.restored };
    state.records.push(rec);
  }
  return rec;
}
