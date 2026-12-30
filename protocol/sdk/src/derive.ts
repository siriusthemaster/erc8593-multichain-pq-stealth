/**
 * Key derivation. ERC-8593 rule 17: chain id is always in the derivation. The account address
 * is included once the address is known. The first key, which the CREATE2 address depends on,
 * is derived from the chain id alone.
 */
import { addressBytes, concatBytes, keccak256, u256be, u64be, utf8 } from "./bytes.ts";
import { pubSeed, treeRoot } from "./hashsig.ts";

export const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

export function firstLeafSeed(master: Uint8Array, chainId: bigint, leaf: number): Uint8Array {
  return keccak256(concatBytes(utf8("erc8593/first/v1"), master, u256be(chainId), new Uint8Array([leaf])));
}

export function laterLeafSeed(
  master: Uint8Array,
  chainId: bigint,
  account: string,
  sequence: bigint,
  leaf: number,
): Uint8Array {
  return keccak256(
    concatBytes(utf8("erc8593/key/v1"), master, u256be(chainId), addressBytes(account), u64be(sequence), new Uint8Array([leaf])),
  );
}

export function leafSeeds(
  master: Uint8Array,
  chainId: bigint,
  account: string | null,
  sequence: bigint,
): Uint8Array[] {
  const out: Uint8Array[] = [];
  for (let i = 0; i < 4; i++) {
    if (sequence === 0n && (account === null || account === ZERO_ADDRESS)) {
      out.push(firstLeafSeed(master, chainId, i));
    } else {
      if (account === null) throw new Error("account required after the first key");
      out.push(laterLeafSeed(master, chainId, account, sequence, i));
    }
  }
  return out;
}

export function keyRoot(
  master: Uint8Array,
  chainId: bigint,
  account: string | null,
  sequence: bigint,
): Uint8Array {
  const hint = sequence === 0n ? ZERO_ADDRESS : account;
  if (hint === null) throw new Error("account required");
  return treeRoot(leafSeeds(master, chainId, account, sequence), pubSeed(chainId, hint));
}

export function recoverySeed(recoveryMaster: Uint8Array): Uint8Array {
  return keccak256(concatBytes(utf8("erc8593/recovery/v1"), recoveryMaster));
}
