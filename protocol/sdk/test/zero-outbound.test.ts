import { test } from "node:test";
import assert from "node:assert/strict";
import {
  derivePayment,
  deriveStealthKeys,
  encodeMetaAddress,
  prepareReceive,
  scanPayment,
  showReceiveAddress,
  type DeploymentConfig,
} from "../src/stealth.ts";
import { keccak256, hexToBytes, bytesToHex } from "../src/bytes.ts";
import { keyRoot, recoverySeed } from "../src/derive.ts";
import { forsPk, forsSign, forsVerify, treeRecover, pubSeed, treeSign } from "../src/hashsig.ts";
import { secp256k1 } from "@noble/curves/secp256k1";
import { sha3_256 } from "@noble/hashes/sha3";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { Wallet } from "../src/wallet.ts";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

type Counter = { calls: string[] };

function installSpies(): { c: Counter; restore: () => void } {
  const c: Counter = { calls: [] };
  const g = globalThis as Record<string, unknown>;
  const saved = new Map<string, PropertyDescriptor | undefined>();
  const spy = (name: string, value: unknown) => {
    saved.set(name, Object.getOwnPropertyDescriptor(g, name));
    Object.defineProperty(g, name, { value, configurable: true, writable: true });
  };
  spy("fetch", async (...a: unknown[]) => {
    c.calls.push("fetch:" + String(a[0]));
    throw new Error("outbound fetch");
  });
  spy("XMLHttpRequest", class {
    open() { c.calls.push("xhr"); }
    send() { c.calls.push("xhr"); }
  });
  spy("WebSocket", class {
    constructor(u: unknown) { c.calls.push("ws:" + String(u)); }
  });
  spy("indexedDB", {
    open: () => { c.calls.push("indexedDB.open"); },
    deleteDatabase: () => { c.calls.push("indexedDB.delete"); },
  });
  const storage = () => ({
    getItem: (k: string) => { c.calls.push("storage.get:" + k); return null; },
    setItem: (k: string) => { c.calls.push("storage.set:" + k); },
    removeItem: (k: string) => { c.calls.push("storage.remove:" + k); },
  });
  spy("localStorage", storage());
  spy("sessionStorage", storage());
  spy("navigator", {
    clipboard: {
      writeText: async () => { c.calls.push("clipboard.write"); },
      readText: async () => { c.calls.push("clipboard.read"); return ""; },
    },
    sendBeacon: () => { c.calls.push("beacon"); return true; },
  });
  return {
    c,
    restore: () => {
      for (const [k, d] of saved) {
        if (d) Object.defineProperty(g, k, d);
        else delete g[k];
      }
    },
  };
}

const seed = keccak256(new TextEncoder().encode("stealth master seed for tests!!!"));

const cfg: DeploymentConfig = {
  chainId: 31337n,
  factory: "0x4444444444444444444444444444444444444444",
  factoryCodeHash: "0x" + "ab".repeat(32),
  keystore: "0x5555555555555555555555555555555555555555",
  authenticator: "0x6666666666666666666666666666666666666666",
  frameModel: "0x7777777777777777777777777777777777777777",
  accountCreationCode: "0x6001600155",
};

test("deriving and showing a stealth meta-address makes 0 outbound calls and 0 writes", () => {
  const spies = installSpies();
  const shown: string[] = [];
  try {
    const keys = deriveStealthKeys(seed, "ML-KEM-1024");
    shown.push(encodeMetaAddress(keys.metaAddress));
    const keys768 = deriveStealthKeys(seed, "ML-KEM-768");
    shown.push(encodeMetaAddress(keys768.metaAddress));
  } finally {
    spies.restore();
  }
  assert.equal(shown.length, 2);
  for (const s of shown) assert.ok(s.startsWith("st:eth:0x"));
  assert.deepEqual(spies.c.calls, []);
});

test("deriving a receive address makes 0 outbound calls and 0 writes", () => {
  const keys = deriveStealthKeys(seed, "ML-KEM-1024");
  const sender = keccak256(new TextEncoder().encode("sender-key-material-32-bytes!!!"));
  const payment = derivePayment(keys.metaAddress, cfg, prepareReceive(keys, 0, cfg), sender, sender);
  const spies = installSpies();
  let shown = "";
  try {
    shown = showReceiveAddress(keys, cfg, cfg, payment);
    const hit = scanPayment(keys, payment, cfg);
    assert.ok(hit);
  } finally {
    spies.restore();
  }
  assert.match(shown, /^0x[0-9a-f]{40}$/);
  assert.deepEqual(spies.c.calls, []);
});

test("receive address is refused until chain and deployment config match", () => {
  const keys = deriveStealthKeys(seed);
  const sender = keccak256(new TextEncoder().encode("sender-key-material-32-bytes!!!"));
  const payment = derivePayment(keys.metaAddress, cfg, prepareReceive(keys, 0, cfg), sender, sender);
  assert.throws(() => showReceiveAddress(keys, cfg, { ...cfg, chainId: 1n }, payment), /chain id/);
  assert.throws(() => showReceiveAddress(keys, cfg, { ...cfg, factoryCodeHash: "0x" + "cd".repeat(32) }, payment), /deployment/);
});

test("foreign viewing key does not recover the payment", () => {
  const keys = deriveStealthKeys(seed);
  const other = deriveStealthKeys(keccak256(new TextEncoder().encode("foreign stealth seed 32 bytes!!!")));
  const sender = keccak256(new TextEncoder().encode("sender-key-material-32-bytes!!!"));
  const payment = derivePayment(keys.metaAddress, cfg, prepareReceive(keys, 0, cfg), sender, sender);
  assert.equal(scanPayment(other, payment, cfg), null);
  assert.ok(scanPayment(keys, payment, cfg));
});

test("scanned payment spends with the rolling key and not with a secp256k1 stealth key", () => {
  const keys = deriveStealthKeys(seed);
  const sender = keccak256(new TextEncoder().encode("sender-key-material-32-bytes!!!"));
  const payment = derivePayment(keys.metaAddress, cfg, prepareReceive(keys, 0, cfg), sender, sender);
  const hit = scanPayment(keys, payment, cfg);
  assert.ok(hit);
  assert.equal("stealthKey" in hit, false);
  const dir = mkdtempSync(join(tmpdir(), "stealth-spend-"));
  const wallet = new Wallet(hit.rollingMaster, hit.recoveryMaster, join(dir, "state.json"), { fresh: true });
  assert.equal(wallet.expectedKey(cfg.chainId, "0x0000000000000000000000000000000000000000", 0n), hit.firstKey);
  const next = wallet.expectedKey(cfg.chainId, payment.receiveAddress, 1n);
  const signed = wallet.sign({
    kind: "call",
    chainId: cfg.chainId,
    account: payment.receiveAddress,
    sequence: 0n,
    to: payment.receiveAddress,
    value: 0n,
    data: "0x",
    nextKey: next,
    gasFloor: 50_000n,
    maxFeePerGas: 1n,
  }, cfg.chainId, 0n, hit.firstKey);
  assert.equal((signed.signature.length - 2) / 2, 2209);
});

test("everything the sender knows is insufficient to spend or recover", () => {
  const keys = deriveStealthKeys(seed);
  const sender = keccak256(new TextEncoder().encode("sender-key-material-32-bytes!!!"));
  const commitment = prepareReceive(keys, 0, cfg);
  const payment = derivePayment(keys.metaAddress, cfg, commitment, sender, sender);
  const meta = keys.metaAddress;
  const epk = secp256k1.getPublicKey(sender, true);
  const shared = ml_kem1024.encapsulate(keys.ek, sender).sharedSecret;
  const ssEc = secp256k1.getSharedSecret(sender, keys.viewingPub, true).slice(1);
  const ss = sha3_256(
    concatForTest(ssEc, shared, epk, payment.kemCiphertext, keys.viewingPub, keys.ek),
  );
  const guessedRolling = keccak256(concatBytesForTest("pq-stealth/rolling-master/v1", ss));
  const guessedRecovery = keccak256(concatBytesForTest("pq-stealth/recovery-master/v1", ss));
  assert.notEqual(bytesToHex(keyRoot(guessedRolling, cfg.chainId, null, 0n)), commitment.firstKey);
  assert.notEqual(bytesToHex(forsPk(recoverySeed(guessedRecovery))), commitment.recoveryKey);

  const message = keccak256(new TextEncoder().encode("sender-spend"));
  const guessedSig = treeSign(
    [guessedRolling, guessedRolling, guessedRolling, guessedRolling],
    pubSeed(cfg.chainId, "0x0000000000000000000000000000000000000000"),
    0,
    message,
  );
  assert.notEqual(bytesToHex(treeRecover(message, pubSeed(cfg.chainId, "0x0000000000000000000000000000000000000000"), guessedSig)), commitment.firstKey);

  const recoverySig = forsSign(recoverySeed(guessedRecovery), message);
  assert.equal(forsVerify(message, hexToBytes(commitment.recoveryKey), recoverySig), false);

  const hit = scanPayment(keys, payment, cfg);
  assert.ok(hit);
  assert.equal(hit.firstKey, commitment.firstKey);
  void meta;
});

function concatForTest(...parts: Uint8Array[]): Uint8Array {
  const label = new TextEncoder().encode("pq-stealth/hybrid-payment/v1");
  const len = label.length + parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(len);
  out.set(label, 0);
  let o = label.length;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function concatBytesForTest(label: string, ss: Uint8Array): Uint8Array {
  const head = new TextEncoder().encode(label);
  const out = new Uint8Array(head.length + ss.length);
  out.set(head, 0);
  out.set(ss, head.length);
  return out;
}
