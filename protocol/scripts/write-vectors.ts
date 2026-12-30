/**
 * Write JSON test vectors from the TypeScript signer.
 * Foundry and the TypeScript tests both check these bytes.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { bytesToHex, keccak256 } from "../sdk/src/bytes.ts";
import { keyRoot, leafSeeds, recoverySeed } from "../sdk/src/derive.ts";
import { forsPk, forsSign, pubSeed, treeSign } from "../sdk/src/hashsig.ts";
import { actionDigest, recoverDigest } from "../sdk/src/wallet.ts";

const master = keccak256(new TextEncoder().encode("rolling-master"));
const recoveryMaster = keccak256(new TextEncoder().encode("rolling-recovery"));
const chainId = 31337n;
const account = "0x1111111111111111111111111111111111111111";
const seeds = leafSeeds(master, chainId, null, 0n);
const seed = pubSeed(chainId, "0x0000000000000000000000000000000000000000");
const message = keccak256(new TextEncoder().encode("vector-message"));
const treeSignature = treeSign(seeds, seed, 0, message);
const rseed = recoverySeed(recoveryMaster);
const forsMessage = keccak256(new TextEncoder().encode("vector-recovery"));
const call = {
  kind: "call" as const,
  chainId,
  account,
  sequence: 0n,
  to: "0x2222222222222222222222222222222222222222",
  value: 0n,
  data: "0x" as const,
  nextKey: ("0x" + "22".repeat(32)) as `0x${string}`,
  gasFloor: 50_000n,
  maxFeePerGas: 1n,
};

const vectors = {
  scheme: "WOTS+-keccak256/w16/n32/tree4",
  recoveryScheme: "FORS-keccak256/k16/a12/n32",
  chainId: chainId.toString(),
  master: bytesToHex(master),
  recoveryMaster: bytesToHex(recoveryMaster),
  firstRoot: bytesToHex(keyRoot(master, chainId, null, 0n)),
  treeMessage: bytesToHex(message),
  treeSignature: bytesToHex(treeSignature),
  treeSignatureBytes: treeSignature.length,
  forsPk: bytesToHex(forsPk(rseed)),
  forsMessage: bytesToHex(forsMessage),
  forsSignature: bytesToHex(forsSign(rseed, forsMessage)),
  forsSignatureBytes: 6656,
  callDigest: bytesToHex(actionDigest(call)),
  recoverDigest: bytesToHex(recoverDigest(chainId, account, 0n, call.nextKey)),
};

const out = join(import.meta.dirname, "..", "contracts", "test", "vectors", "erc8593.json");
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, JSON.stringify(vectors, null, 2) + "\n");
console.log(out);
