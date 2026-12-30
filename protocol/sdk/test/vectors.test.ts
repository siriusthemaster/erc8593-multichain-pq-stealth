import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { bytesToHex, hexToBytes, keccak256 } from "../src/bytes.ts";
import { keyRoot, leafSeeds, recoverySeed } from "../src/derive.ts";
import { forsPk, forsSign, forsVerify, pubSeed, treeRecover, treeSign } from "../src/hashsig.ts";
import { actionDigest, recoverDigest } from "../src/wallet.ts";

const path = join(import.meta.dirname, "..", "..", "contracts", "test", "vectors", "erc8593.json");


test("JSON vectors match the TypeScript signer", () => {
  const v = JSON.parse(readFileSync(path, "utf8")) as Record<string, string | number>;
  const master = hexToBytes(String(v.master));
  const recoveryMaster = hexToBytes(String(v.recoveryMaster));
  const chainId = BigInt(String(v.chainId));
  const seeds = leafSeeds(master, chainId, null, 0n);
  const seed = pubSeed(chainId, "0x0000000000000000000000000000000000000000");
  const message = hexToBytes(String(v.treeMessage));
  assert.equal(bytesToHex(keyRoot(master, chainId, null, 0n)), v.firstRoot);
  const sig = treeSign(seeds, seed, 0, message);
  assert.equal(bytesToHex(sig), v.treeSignature);
  assert.equal(sig.length, 2209);
  assert.equal(bytesToHex(treeRecover(message, seed, sig)), v.firstRoot);
  const rseed = recoverySeed(recoveryMaster);
  assert.equal(bytesToHex(forsPk(rseed)), v.forsPk);
  const forsMessage = hexToBytes(String(v.forsMessage));
  const forsSignature = forsSign(rseed, forsMessage);
  assert.equal(bytesToHex(forsSignature), v.forsSignature);
  assert.equal(forsVerify(forsMessage, hexToBytes(String(v.forsPk)), forsSignature), true);
  const account = "0x1111111111111111111111111111111111111111";
  const nextKey = ("0x" + "22".repeat(32)) as `0x${string}`;
  assert.equal(
    bytesToHex(actionDigest({
      kind: "call",
      chainId,
      account,
      sequence: 0n,
      to: "0x2222222222222222222222222222222222222222",
      value: 0n,
      data: "0x",
      nextKey,
      gasFloor: 50_000n,
      maxFeePerGas: 1n,
    })),
    v.callDigest,
  );
  assert.equal(bytesToHex(recoverDigest(chainId, account, 0n, nextKey)), v.recoverDigest);
  assert.equal(bytesToHex(keccak256(new TextEncoder().encode("vector-message"))), v.treeMessage);
});
