/**
 * Stealth meta-address derivation. ML-KEM-1024 is the default. ML-KEM-768 remains readable
 * for compatibility with the earlier scheme 3 wire size.
 *
 * The hybrid secret is secp256k1 ECDH plus ML-KEM. That secret is only a viewing tag.
 * Hash-based keys have no non-interactive public derivation, so the spend and recovery
 * secrets come only from recipient-only masters. The recipient precomputes a one-time
 * public commitment and hands it to the sender. The receive address is the CREATE2 address
 * of that rolling account. A normal spend is authorized only by the rolling hash-based key.
 *
 * Interactivity: the sender cannot compute the receive address from the meta-address alone.
 * The recipient must hand over an unused commitment first.
 * Linkability: a published pool of commitments links those addresses to the recipient before
 * payment. A commitment handed only to one sender does not publish that link. Reusing a slot
 * links the payments that share it.
 *
 * secp256k1 remains in two places:
 * - viewing: the recipient's viewing key and the sender's key for that payment do ECDH
 * - the outer Ethereum transaction: a secp256k1 EOA pays gas and submits execute or recover
 *
 * The spending public key stays in the meta-address so the wire format is unchanged. It does
 * not authorize a spend.
 *
 * Every function is pure and local.
 */
import { secp256k1 } from "@noble/curves/secp256k1";
import { sha256 } from "@noble/hashes/sha256";
import { sha3_256 } from "@noble/hashes/sha3";
import { ml_kem1024, ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { addressBytes, bytesToBig, bytesToHex, concatBytes, hexToBytes, keccak256, u256be, utf8, type Hex } from "./bytes.ts";
import { keyRoot, recoverySeed } from "./derive.ts";
import { forsPk } from "./hashsig.ts";

/** Slots a recipient can scan from keys alone. A payment must use a slot in this window. */
export const STEALTH_SLOT_LIMIT = 32;

const CURVE_N = secp256k1.CURVE.n;

export const META_LEN_1024 = 66 + 1568;
export const META_LEN_768 = 66 + 1184;

export type KemName = "ML-KEM-1024" | "ML-KEM-768";

export type StealthKeys = {
  kem: KemName;
  spendingKey: Uint8Array;
  viewingKey: Uint8Array;
  spendMaster: Uint8Array;
  recoveryMaster: Uint8Array;
  kemSeed: Uint8Array;
  spendingPub: Uint8Array;
  viewingPub: Uint8Array;
  ek: Uint8Array;
  dk: Uint8Array;
  metaAddress: Uint8Array;
};

export type DeploymentConfig = {
  chainId: bigint;
  factory: string;
  factoryCodeHash: string;
  keystore: string;
  authenticator: string;
  frameModel: string;
  accountCreationCode: Hex;
};

function kemOf(name: KemName) {
  return name === "ML-KEM-1024" ? ml_kem1024 : ml_kem768;
}

export function deriveStealthKeys(master: Uint8Array, kem: KemName = "ML-KEM-1024"): StealthKeys {
  const spendingKey = scalarFrom(sha256(concatBytes(utf8("stealth/spend/v1"), master)));
  const viewingKey = scalarFrom(sha256(concatBytes(utf8("stealth/view/v1"), master)));
  const spendMaster = sha256(concatBytes(utf8("stealth/rolling-master/v1"), master));
  const recoveryMaster = sha256(concatBytes(utf8("stealth/recovery-master/v1"), master));
  const kemSeed = concatBytes(sha256(concatBytes(utf8("stealth/kem-d/v1"), master)), sha256(concatBytes(utf8("stealth/kem-z/v1"), master)));
  const spendingPub = secp256k1.getPublicKey(spendingKey, true);
  const viewingPub = secp256k1.getPublicKey(viewingKey, true);
  const { publicKey, secretKey } = kemOf(kem).keygen(kemSeed);
  return {
    kem,
    spendingKey,
    viewingKey,
    spendMaster,
    recoveryMaster,
    kemSeed,
    spendingPub,
    viewingPub,
    ek: publicKey,
    dk: secretKey,
    metaAddress: concatBytes(spendingPub, viewingPub, publicKey),
  };
}

export function encodeMetaAddress(meta: Uint8Array): string {
  if (meta.length !== META_LEN_1024 && meta.length !== META_LEN_768) throw new Error("meta-address length");
  return "st:eth:" + bytesToHex(meta);
}

export function parseMetaAddress(input: string | Uint8Array): { kem: KemName; spendingPub: Uint8Array; viewingPub: Uint8Array; ek: Uint8Array } {
  const b = typeof input === "string" ? hexToBytes(input.startsWith("st:eth:") ? input.slice(7) : input) : input;
  let kem: KemName;
  if (b.length === META_LEN_1024) kem = "ML-KEM-1024";
  else if (b.length === META_LEN_768) kem = "ML-KEM-768";
  else throw new Error("meta-address must be ML-KEM-1024 or ML-KEM-768");
  return { kem, spendingPub: b.slice(0, 33), viewingPub: b.slice(33, 66), ek: b.slice(66) };
}

function scalarFrom(b: Uint8Array): Uint8Array {
  let n = bytesToBig(b) % CURVE_N;
  if (n === 0n) n = 1n;
  return u256be(n);
}

function wordAddress(addr: string): Uint8Array {
  const out = new Uint8Array(32);
  out.set(addressBytes(addr), 12);
  return out;
}

function wordBool(v: boolean): Uint8Array {
  const out = new Uint8Array(32);
  out[31] = v ? 1 : 0;
  return out;
}

function abiEncodeWords(words: Uint8Array[]): Uint8Array {
  return concatBytes(...words);
}

/** CREATE2 address of the rolling account. The salt does not include the chain id. */
export function predictRollingAccount(
  cfg: DeploymentConfig,
  firstKey: Uint8Array,
  recoveryKey: Uint8Array,
): Hex {
  const args = abiEncodeWords([
    wordAddress(cfg.keystore),
    wordAddress(cfg.authenticator),
    wordAddress(cfg.frameModel),
    wordAddress(cfg.factory),
    firstKey,
    recoveryKey,
    wordBool(false),
  ]);
  const initCode = concatBytes(hexToBytes(cfg.accountCreationCode), args);
  const salt = keccak256(abiEncodeWords([firstKey, recoveryKey]));
  const packed = concatBytes(new Uint8Array([0xff]), addressBytes(cfg.factory), salt, keccak256(initCode));
  return bytesToHex(keccak256(packed).slice(12));
}

function slotWord(slot: number): Uint8Array {
  const out = new Uint8Array(4);
  out[0] = (slot >>> 24) & 0xff;
  out[1] = (slot >>> 16) & 0xff;
  out[2] = (slot >>> 8) & 0xff;
  out[3] = slot & 0xff;
  return out;
}

/** Recipient-only slot secrets. The payment secret is not an input. */
export function slotMasters(keys: StealthKeys, slot: number): { rollingMaster: Uint8Array; recoveryMaster: Uint8Array } {
  if (!Number.isInteger(slot) || slot < 0 || slot >= STEALTH_SLOT_LIMIT) throw new Error("stealth slot is outside the scan window");
  return {
    rollingMaster: keccak256(concatBytes(utf8("pq-stealth/slot-rolling/v1"), keys.spendMaster, slotWord(slot))),
    recoveryMaster: keccak256(concatBytes(utf8("pq-stealth/slot-recovery/v1"), keys.recoveryMaster, slotWord(slot))),
  };
}

export type ReceiveCommitment = {
  slot: number;
  firstKey: Hex;
  recoveryKey: Hex;
  receiveAddress: Hex;
};

/** Public one-time commitment. The sender receives this, and never the slot secrets. */
export function prepareReceive(keys: StealthKeys, slot: number, cfg: DeploymentConfig): ReceiveCommitment {
  const masters = slotMasters(keys, slot);
  const firstKey = keyRoot(masters.rollingMaster, cfg.chainId, null, 0n);
  const recoveryKey = forsPk(recoverySeed(masters.recoveryMaster));
  return {
    slot,
    firstKey: bytesToHex(firstKey),
    recoveryKey: bytesToHex(recoveryKey),
    receiveAddress: predictRollingAccount(cfg, firstKey, recoveryKey),
  };
}

function hybridSecret(
  viewingKey: Uint8Array,
  viewingPub: Uint8Array,
  ek: Uint8Array,
  senderPubKey: Uint8Array,
  kemCiphertext: Uint8Array,
  ssPq: Uint8Array,
): Uint8Array {
  const ssEc = secp256k1.getSharedSecret(viewingKey, senderPubKey, true).slice(1);
  return sha3_256(concatBytes(utf8("pq-stealth/hybrid-payment/v1"), ssEc, ssPq, senderPubKey, kemCiphertext, viewingPub, ek));
}

export type Payment = {
  kem: KemName;
  senderPubKey: Uint8Array;
  kemCiphertext: Uint8Array;
  viewTag: number;
  receiveAddress: Hex;
  firstKey: Hex;
  recoveryKey: Hex;
};

export function derivePayment(
  metaInput: string | Uint8Array,
  cfg: DeploymentConfig,
  commitment: ReceiveCommitment,
  senderKey?: Uint8Array,
  kemMessage?: Uint8Array,
): Payment {
  const meta = parseMetaAddress(metaInput);
  const predicted = predictRollingAccount(cfg, hexToBytes(commitment.firstKey), hexToBytes(commitment.recoveryKey));
  if (predicted.toLowerCase() !== commitment.receiveAddress.toLowerCase()) {
    throw new Error("commitment does not match its CREATE2 address");
  }
  const esk = senderKey ?? secp256k1.utils.randomPrivateKey();
  const epk = secp256k1.getPublicKey(esk, true);
  const { cipherText, sharedSecret } = kemOf(meta.kem).encapsulate(meta.ek, kemMessage);
  const ssEc = secp256k1.getSharedSecret(esk, meta.viewingPub, true).slice(1);
  const ss = sha3_256(
    concatBytes(utf8("pq-stealth/hybrid-payment/v1"), ssEc, sharedSecret, epk, cipherText, meta.viewingPub, meta.ek),
  );
  const viewTag = sha256(concatBytes(utf8("pq-stealth/view-tag/v1"), ss))[0]!;
  return {
    kem: meta.kem,
    senderPubKey: epk,
    kemCiphertext: cipherText,
    viewTag,
    receiveAddress: commitment.receiveAddress,
    firstKey: commitment.firstKey,
    recoveryKey: commitment.recoveryKey,
  };
}

export type ScannedPayment = {
  rollingMaster: Uint8Array;
  recoveryMaster: Uint8Array;
  firstKey: Hex;
  recoveryKey: Hex;
  receiveAddress: Hex;
};

export function scanPayment(
  keys: StealthKeys,
  ann: { senderPubKey: Uint8Array; kemCiphertext: Uint8Array; viewTag: number; receiveAddress: Hex },
  cfg: DeploymentConfig,
): ScannedPayment | null {
  if (ann.kemCiphertext.length !== keys.ek.length) return null;
  try {
    const ssPq = kemOf(keys.kem).decapsulate(ann.kemCiphertext, keys.dk);
    const ss = hybridSecret(keys.viewingKey, keys.viewingPub, keys.ek, ann.senderPubKey, ann.kemCiphertext, ssPq);
    const viewTag = sha256(concatBytes(utf8("pq-stealth/view-tag/v1"), ss))[0]!;
    if (viewTag !== ann.viewTag) return null;
    for (let slot = 0; slot < STEALTH_SLOT_LIMIT; slot++) {
      const commitment = prepareReceive(keys, slot, cfg);
      if (commitment.receiveAddress.toLowerCase() !== ann.receiveAddress.toLowerCase()) continue;
      const masters = slotMasters(keys, slot);
      return {
        rollingMaster: masters.rollingMaster,
        recoveryMaster: masters.recoveryMaster,
        firstKey: commitment.firstKey,
        recoveryKey: commitment.recoveryKey,
        receiveAddress: commitment.receiveAddress,
      };
    }
    return null;
  } catch {
    return null;
  }
}

/** Show a receive address only after chain id and factory code hash match the expected deployment. */
export function showReceiveAddress(
  keys: StealthKeys,
  cfg: DeploymentConfig,
  observed: { chainId: bigint; factory: string; factoryCodeHash: string },
  payment: Payment,
): Hex {
  void keys;
  if (cfg.chainId !== observed.chainId) throw new Error("chain id is not verified");
  if (cfg.factory.toLowerCase() !== observed.factory.toLowerCase()) throw new Error("factory is not verified");
  if (cfg.factoryCodeHash.toLowerCase() !== observed.factoryCodeHash.toLowerCase()) {
    throw new Error("deployment config is not verified");
  }
  if (payment.receiveAddress.length !== 42) throw new Error("bad address");
  return payment.receiveAddress;
}
