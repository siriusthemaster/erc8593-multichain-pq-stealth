import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, copyFileSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { keccak256, bytesToHex } from "../src/bytes.ts";
import { forsPk, forsSign, forsVerify, treeRecover, pubSeed, treeSign, RECOVERY_BUDGET } from "../src/hashsig.ts";
import { keyRoot, leafSeeds, recoverySeed } from "../src/derive.ts";
import { Wallet, WalletError, actionDigest } from "../src/wallet.ts";
import { acquireLock, releaseLock } from "../src/store.ts";

const master = keccak256(new TextEncoder().encode("wallet-master-seed-32-bytes!!"));
const recovery = keccak256(new TextEncoder().encode("wallet-recovery-seed-32bytes!"));

function fresh(opts: { deviceId?: number; deviceCount?: number } = {}): { wallet: Wallet; dir: string; path: string } {
  const dir = mkdtempSync(join(tmpdir(), "wallet-"));
  const path = join(dir, "state.json");
  return { wallet: new Wallet(master, recovery, path, { fresh: true, ...opts }), dir, path };
}

const account = "0x1111111111111111111111111111111111111111";

function call(chainId: bigint, fee: bigint, sequence = 0n) {
  const nextKey = ("0x" + "22".repeat(32)) as `0x${string}`;
  return {
    kind: "call" as const,
    chainId,
    account,
    sequence,
    to: "0x2222222222222222222222222222222222222222",
    value: 0n,
    data: "0x" as `0x${string}`,
    nextKey,
    gasFloor: 50_000n,
    maxFeePerGas: fee,
  };
}

test("wots tree and fors round trip", () => {
  const seeds = leafSeeds(master, 1n, null, 0n);
  const seed = pubSeed(1n, "0x0000000000000000000000000000000000000000");
  const root = keyRoot(master, 1n, null, 0n);
  const msg = keccak256(new TextEncoder().encode("msg"));
  const sig = treeSign(seeds, seed, 0, msg);
  assert.equal(bytesToHex(treeRecover(msg, seed, sig)), bytesToHex(root));
  const rseed = recoverySeed(recovery);
  const pk = forsPk(rseed);
  const rsig = forsSign(rseed, msg);
  assert.equal(forsVerify(msg, pk, rsig), true);
  assert.equal(sig.length, 2209);
  assert.equal(rsig.length, 6656);
});

test("same message returns the same signature and a fee bump uses another leaf", () => {
  const { wallet: w } = fresh();
  const key = w.expectedKey(1n, account, 0n);
  const a = call(1n, 10n);
  const first = w.sign(a, 1n, 0n, key);
  const again = w.sign(a, 1n, 0n, key);
  assert.equal(again.signature, first.signature);
  assert.equal(again.leaf, first.leaf);
  const bump = w.sign(call(1n, 11n), 1n, 0n, key);
  assert.notEqual(bump.leaf, first.leaf);
  assert.notEqual(bump.signature, first.signature);
  w.sign(call(1n, 12n), 1n, 0n, key);
  w.sign(call(1n, 13n), 1n, 0n, key);
  assert.throws(() => w.sign(call(1n, 14n), 1n, 0n, key), WalletError);
});

test("chain B refuses a key derived for chain A", () => {
  const { wallet: w } = fresh();
  const keyA = w.expectedKey(1n, account, 0n);
  assert.throws(() => w.sign(call(2n, 10n), 1n, 0n, keyA), /another chain/);
});

test("restored wallet refuses to sign until recovery", () => {
  const dir = mkdtempSync(join(tmpdir(), "wallet-"));
  const path = join(dir, "state.json");
  const restored = new Wallet(master, recovery, path);
  const key = restored.expectedKey(1n, account, 0n);
  assert.throws(() => restored.sign(call(1n, 10n), 1n, 0n, key), /recover/);
  const next = restored.expectedKey(1n, account, 1n);
  restored.recover(1n, account, 0n, next);
  const signed = restored.sign(call(1n, 10n, 1n), 1n, 1n, next);
  assert.equal(signed.leaf, 0);
});

test("shared recovery budget stops at the configured limit", () => {
  const { wallet: w } = fresh();
  const next = ("0x" + "33".repeat(32)) as `0x${string}`;
  for (let i = 0; i < RECOVERY_BUDGET; i++) w.recover(1n, account, BigInt(i), next);
  assert.throws(() => w.recover(2n, account, 0n, next), /budget/);
});

test("action digest changes when maxFeePerGas changes", () => {
  assert.notEqual(bytesToHex(actionDigest(call(1n, 1n))), bytesToHex(actionDigest(call(1n, 2n))));
});

test("reloaded wallet returns the stored signature for the same message", () => {
  const dir = mkdtempSync(join(tmpdir(), "wallet-"));
  const path = join(dir, "state.json");
  const w = new Wallet(master, recovery, path, { fresh: true });
  const key = w.expectedKey(1n, account, 0n);
  const first = w.sign(call(1n, 10n), 1n, 0n, key);
  const again = new Wallet(master, recovery, path);
  const second = again.sign(call(1n, 10n), 1n, 0n, key);
  assert.equal(second.signature, first.signature);
  assert.equal(second.leaf, first.leaf);
});

test("wallet refuses to sign when the chain is behind its record", () => {
  const { wallet: w } = fresh();
  const key0 = w.expectedKey(1n, account, 0n);
  w.sign(call(1n, 10n), 1n, 0n, key0);
  const key1 = w.expectedKey(1n, account, 1n);
  w.sign(call(1n, 10n, 1n), 1n, 1n, key1);
  assert.throws(() => w.sign(call(1n, 11n, 1n), 1n, 0n, key0), /behind/);
});

test("a reorg that puts the chain behind refuses even the stored signature", () => {
  const { wallet: w } = fresh();
  const key0 = w.expectedKey(1n, account, 0n);
  const first = w.sign(call(1n, 10n), 1n, 0n, key0);
  const key1 = w.expectedKey(1n, account, 1n);
  w.sign(call(1n, 10n, 1n), 1n, 1n, key1);
  assert.throws(() => w.sign(call(1n, 10n), 1n, 0n, key0), /behind/);
  assert.equal(first.leaf, 0);
});

test("dropped transaction can be resent with the stored signature", () => {
  const { wallet: w } = fresh();
  const key = w.expectedKey(1n, account, 0n);
  const first = w.sign(call(1n, 10n), 1n, 0n, key);
  const retry = w.sign(call(1n, 10n), 1n, 0n, key);
  assert.equal(retry.signature, first.signature);
});

test("replaced transaction uses another leaf and does not reuse the first", () => {
  const { wallet: w } = fresh();
  const key = w.expectedKey(1n, account, 0n);
  const first = w.sign(call(1n, 10n), 1n, 0n, key);
  const replaced = w.sign(call(1n, 99n), 1n, 0n, key);
  assert.notEqual(replaced.leaf, first.leaf);
});

test("two devices own different leaves of the same sequence", () => {
  const a = fresh({ deviceId: 0, deviceCount: 2 }).wallet;
  const b = fresh({ deviceId: 1, deviceCount: 2 }).wallet;
  const key = a.expectedKey(1n, account, 0n);
  const left = a.sign(call(1n, 10n), 1n, 0n, key);
  const right = b.sign(call(1n, 11n), 1n, 0n, key);
  assert.equal(left.leaf, 0);
  assert.equal(right.leaf, 1);
  const leftAgain = a.sign(call(1n, 12n), 1n, 0n, key);
  assert.equal(leftAgain.leaf, 2);
  assert.throws(() => a.sign(call(1n, 13n), 1n, 0n, key), /exhausted/);
});

test("a second signer cannot take the state lock", () => {
  const { wallet: w, path } = fresh();
  const key = w.expectedKey(1n, account, 0n);
  acquireLock(path);
  try {
    assert.throws(() => w.sign(call(1n, 10n), 1n, 0n, key), /another signer/);
  } finally {
    releaseLock(path);
  }
});

test("a copied state file must recover before a new signature", () => {
  const { wallet: w, dir, path } = fresh();
  const key = w.expectedKey(1n, account, 0n);
  w.sign(call(1n, 10n), 1n, 0n, key);
  const copyDir = mkdtempSync(join(tmpdir(), "copy-"));
  const copyPath = join(copyDir, "state.json");
  copyFileSync(path, copyPath);
  copyFileSync(path + ".live", copyPath + ".live");
  const copied = new Wallet(master, recovery, copyPath);
  assert.throws(() => copied.sign(call(1n, 11n), 1n, 0n, key), /recover/);
  void dir;
});

test("a stale backup restored over the live state must recover", () => {
  const { wallet: w, path } = fresh();
  const key = w.expectedKey(1n, account, 0n);
  w.sign(call(1n, 10n), 1n, 0n, key);
  const backup = readFileSync(path);
  const live = readFileSync(path + ".live");
  w.sign(call(1n, 11n), 1n, 0n, key);
  writeFileSync(path, backup);
  writeFileSync(path + ".live", live);
  // A complete old backup matches its own sidecar. Opening it as a backup forces recovery.
  const stale = new Wallet(master, recovery, path, { backup: true });
  assert.throws(() => stale.sign(call(1n, 12n), 1n, 0n, key), /recover/);
});

test("recovery retry returns the stored signature and spends the budget once", () => {
  const { wallet: w } = fresh();
  const next = w.expectedKey(1n, account, 1n);
  const first = w.recover(1n, account, 0n, next);
  const again = w.recover(1n, account, 0n, next);
  assert.equal(again, first);
  assert.equal(w.state.recoveriesUsed, 1);
});

test("recovering one account after a backup does not unlock another account", () => {
  const dir = mkdtempSync(join(tmpdir(), "wallet-"));
  const path = join(dir, "state.json");
  const live = new Wallet(master, recovery, path, { fresh: true });
  const accountB = "0x3333333333333333333333333333333333333333";
  const keyA = live.expectedKey(1n, account, 0n);
  const keyB = live.expectedKey(1n, accountB, 0n);
  live.sign(call(1n, 10n), 1n, 0n, keyA);
  live.sign({ ...call(1n, 10n), account: accountB }, 1n, 0n, keyB);
  const backup = readFileSync(path);
  const sidecar = readFileSync(path + ".live");
  live.sign(call(1n, 11n), 1n, 0n, keyA);
  live.sign({ ...call(1n, 11n), account: accountB }, 1n, 0n, keyB);
  writeFileSync(path, backup);
  writeFileSync(path + ".live", sidecar);

  const stale = new Wallet(master, recovery, path, { backup: true });
  const nextA = stale.expectedKey(1n, account, 1n);
  stale.recover(1n, account, 0n, nextA);
  const signedA = stale.sign(call(1n, 10n, 1n), 1n, 1n, nextA);
  assert.equal(signedA.leaf, 0);
  assert.throws(() => stale.sign({ ...call(1n, 12n), account: accountB }, 1n, 0n, keyB), /recover/);

  const accountC = "0x4444444444444444444444444444444444444444";
  const keyC = stale.expectedKey(1n, accountC, 0n);
  assert.throws(() => stale.sign({ ...call(1n, 10n), account: accountC }, 1n, 0n, keyC), /recover/);

  const reloaded = new Wallet(master, recovery, path);
  const againA = reloaded.sign(call(1n, 10n, 1n), 1n, 1n, nextA);
  assert.equal(againA.signature, signedA.signature);
  assert.throws(() => reloaded.sign({ ...call(1n, 12n), account: accountB }, 1n, 0n, keyB), /recover/);
});

test("two devices cannot spend more than the shared recovery budget", () => {
  const a = fresh({ deviceId: 0, deviceCount: 2 }).wallet;
  const b = fresh({ deviceId: 1, deviceCount: 2 }).wallet;
  const next = ("0x" + "33".repeat(32)) as `0x${string}`;
  for (let i = 0; i < 8; i++) a.recover(1n, account, BigInt(i), next);
  for (let i = 0; i < 8; i++) b.recover(1n, account, BigInt(i), next);
  assert.equal(a.state.recoveriesUsed + b.state.recoveriesUsed, RECOVERY_BUDGET);
  assert.throws(() => a.recover(1n, account, 8n, next), /budget/);
  assert.throws(() => b.recover(1n, account, 8n, next), /budget/);
});

test("a failed state write does not release a signature", () => {
  const { wallet: w, dir, path } = fresh();
  const key = w.expectedKey(1n, account, 0n);
  chmodSync(path, 0o400);
  chmodSync(dir, 0o500);
  try {
    assert.throws(() => w.sign(call(1n, 10n), 1n, 0n, key));
  } finally {
    chmodSync(dir, 0o700);
    chmodSync(path, 0o600);
  }
  const raw = JSON.parse(readFileSync(path, "utf8")) as { records: { signed: unknown[] }[] };
  assert.equal(raw.records.length, 0);
  const signed = w.sign(call(1n, 10n), 1n, 0n, key);
  assert.equal(signed.leaf, 0);
});
