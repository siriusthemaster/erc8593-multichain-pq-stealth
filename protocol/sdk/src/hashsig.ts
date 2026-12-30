/**
 * WOTS+ and FORS over Keccak-256. Matches protocol/contracts/src/libraries.
 * A WOTS+ key must sign at most one message.
 */
import { bytesToHex, concatBytes, keccak256, u256be, utf8, type Hex } from "./bytes.ts";

export const WOTS_W = 16;
export const WOTS_LEN = 67;
export const WOTS_SIG = 67 * 32;
export const TREE_LEAVES = 4;
export const TREE_SIG = 1 + WOTS_SIG + 64;
export const FORS_K = 16;
export const FORS_A = 12;
export const FORS_LEAVES = 1 << FORS_A;
export const FORS_SIG = FORS_K * (32 + FORS_A * 32);
export const SIGNATURES_PER_KEY = 4;
/** Last recovery count whose coverage bound stays at or above 128 classical bits. */
export const RECOVERY_BUDGET = 16;

export function pubSeed(chainId: bigint, account: string): Uint8Array {
  const addr = account === "0x" || account === "0x0000000000000000000000000000000000000000"
    ? new Uint8Array(20)
    : hexAddr(account);
  return keccak256(concatBytes(utf8("erc8593/pubseed/v1"), u256be(chainId), addr)).slice(0, 16);
}

function hexAddr(account: string): Uint8Array {
  const h = account.startsWith("0x") ? account.slice(2) : account;
  if (h.length !== 40) throw new Error("bad account");
  const out = new Uint8Array(20);
  for (let i = 0; i < 20; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function digits(hash: Uint8Array): number[] {
  const d = new Array<number>(67);
  let csum = 0;
  for (let i = 0; i < 32; i++) {
    const b = hash[i]!;
    d[2 * i] = b >> 4;
    d[2 * i + 1] = b & 0x0f;
    csum += 15 - (b >> 4) + 15 - (b & 0x0f);
  }
  csum <<= 4;
  d[64] = (csum >> 12) & 0x0f;
  d[65] = (csum >> 8) & 0x0f;
  d[66] = (csum >> 4) & 0x0f;
  return d;
}

function chain(x: Uint8Array, i: number, from: number, to: number, seed: Uint8Array): Uint8Array {
  let cur = x;
  for (let j = from; j < to; j++) {
    cur = keccak256(concatBytes(utf8("wots+/f/v1"), seed, new Uint8Array([i, j]), cur));
  }
  return cur;
}

export function wotsSk(seed: Uint8Array, i: number): Uint8Array {
  return keccak256(concatBytes(utf8("erc8593/wots/sk/v1"), seed, new Uint8Array([i])));
}

export function wotsPk(seed: Uint8Array, seedPub: Uint8Array): Uint8Array {
  const tops: Uint8Array[] = [];
  for (let i = 0; i < WOTS_LEN; i++) {
    tops.push(chain(wotsSk(seed, i), i, 0, WOTS_W - 1, seedPub));
  }
  return keccak256(concatBytes(utf8("wots+/pk/v1"), seedPub, ...tops));
}

export function wotsSign(seed: Uint8Array, seedPub: Uint8Array, message: Uint8Array): Uint8Array {
  const d = digits(message);
  const parts: Uint8Array[] = [];
  for (let i = 0; i < WOTS_LEN; i++) {
    parts.push(chain(wotsSk(seed, i), i, 0, d[i]!, seedPub));
  }
  return concatBytes(...parts);
}

export function wotsRecover(message: Uint8Array, seedPub: Uint8Array, sig: Uint8Array): Uint8Array {
  if (sig.length !== WOTS_SIG) throw new Error("bad wots signature length");
  const d = digits(message);
  const tops: Uint8Array[] = [];
  for (let i = 0; i < WOTS_LEN; i++) {
    const x = sig.slice(i * 32, i * 32 + 32);
    tops.push(chain(x, i, d[i]!, WOTS_W - 1, seedPub));
  }
  return keccak256(concatBytes(utf8("wots+/pk/v1"), seedPub, ...tops));
}

export function leafOf(pk: Uint8Array): Uint8Array {
  return keccak256(concatBytes(utf8("erc8593/leaf/v1"), pk));
}

export function node(left: Uint8Array, right: Uint8Array): Uint8Array {
  return keccak256(concatBytes(utf8("erc8593/node/v1"), left, right));
}

export function treeRoot(leafSeeds: Uint8Array[], seedPub: Uint8Array): Uint8Array {
  if (leafSeeds.length !== 4) throw new Error("tree needs 4 leaves");
  const leaves = leafSeeds.map((s) => leafOf(wotsPk(s, seedPub)));
  return node(node(leaves[0]!, leaves[1]!), node(leaves[2]!, leaves[3]!));
}

export function treeSign(leafSeeds: Uint8Array[], seedPub: Uint8Array, index: number, message: Uint8Array): Uint8Array {
  if (index < 0 || index > 3) throw new Error("leaf index");
  const leaves = leafSeeds.map((s) => leafOf(wotsPk(s, seedPub)));
  const wots = wotsSign(leafSeeds[index]!, seedPub, message);
  const sib0 = (index & 1) === 0 ? leaves[index + 1]! : leaves[index - 1]!;
  const n0 = node(leaves[0]!, leaves[1]!);
  const n1 = node(leaves[2]!, leaves[3]!);
  const sib1 = index < 2 ? n1 : n0;
  return concatBytes(new Uint8Array([index]), wots, sib0, sib1);
}

export function treeRecover(message: Uint8Array, seedPub: Uint8Array, sig: Uint8Array): Uint8Array {
  if (sig.length !== TREE_SIG) throw new Error("bad tree signature length");
  const index = sig[0]!;
  if (index > 3) throw new Error("leaf index");
  const pk = wotsRecover(message, seedPub, sig.slice(1, 1 + WOTS_SIG));
  let acc = leafOf(pk);
  let path = index;
  for (let level = 0; level < 2; level++) {
    const sib = sig.slice(1 + WOTS_SIG + level * 32, 1 + WOTS_SIG + level * 32 + 32);
    acc = (path & 1) === 0 ? node(acc, sib) : node(sib, acc);
    path >>= 1;
  }
  return acc;
}

function u16be(n: number): Uint8Array {
  return new Uint8Array([(n >> 8) & 0xff, n & 0xff]);
}

function forsSk(seed: Uint8Array, tree: number, index: number): Uint8Array {
  return keccak256(concatBytes(utf8("fors/sk/v1"), seed, new Uint8Array([tree]), u16be(index)));
}

function forsLeaf(seed: Uint8Array, tree: number, index: number): Uint8Array {
  return keccak256(concatBytes(utf8("fors/leaf/v1"), forsSk(seed, tree, index)));
}

function forsLeaves(seed: Uint8Array, tree: number): Uint8Array[] {
  const nodes = new Array<Uint8Array>(FORS_LEAVES);
  for (let i = 0; i < FORS_LEAVES; i++) nodes[i] = forsLeaf(seed, tree, i);
  return nodes;
}

function forsRootOf(nodes: Uint8Array[]): Uint8Array {
  let width = nodes.length;
  const layer = nodes.slice();
  while (width > 1) {
    for (let i = 0; i < width / 2; i++) {
      layer[i] = keccak256(concatBytes(utf8("fors/node/v1"), layer[2 * i]!, layer[2 * i + 1]!));
    }
    width /= 2;
  }
  return layer[0]!;
}

export function forsPk(seed: Uint8Array): Uint8Array {
  const roots: Uint8Array[] = [];
  for (let t = 0; t < FORS_K; t++) roots.push(forsRootOf(forsLeaves(seed, t)));
  return keccak256(concatBytes(utf8("fors/pk/v1"), ...roots));
}

function forsIndex(message: Uint8Array, tree: number): number {
  const h = keccak256(concatBytes(utf8("fors/msg/v1"), message));
  let hv = 0n;
  for (const b of h) hv = (hv << 8n) | BigInt(b);
  return Number((hv >> BigInt(tree * FORS_A)) & BigInt(FORS_LEAVES - 1));
}

export function forsSign(seed: Uint8Array, message: Uint8Array): Uint8Array {
  const parts: Uint8Array[] = [];
  for (let t = 0; t < FORS_K; t++) {
    const idx = forsIndex(message, t);
    const layer = forsLeaves(seed, t);
    parts.push(forsSk(seed, t, idx));
    let path = idx;
    let width = FORS_LEAVES;
    for (let level = 0; level < FORS_A; level++) {
      parts.push(layer[path ^ 1]!);
      for (let i = 0; i < width / 2; i++) {
        layer[i] = keccak256(concatBytes(utf8("fors/node/v1"), layer[2 * i]!, layer[2 * i + 1]!));
      }
      width /= 2;
      path >>= 1;
    }
  }
  return concatBytes(...parts);
}

export function forsVerify(message: Uint8Array, pk: Uint8Array, sig: Uint8Array): boolean {
  if (sig.length !== FORS_SIG) return false;
  const roots: Uint8Array[] = [];
  for (let t = 0; t < FORS_K; t++) {
    const idx = forsIndex(message, t);
    const off = t * (32 + FORS_A * 32);
    let nodeHash = keccak256(concatBytes(utf8("fors/leaf/v1"), sig.slice(off, off + 32)));
    let path = idx;
    for (let level = 0; level < FORS_A; level++) {
      const sib = sig.slice(off + 32 + level * 32, off + 64 + level * 32);
      nodeHash = (path & 1) === 0
        ? keccak256(concatBytes(utf8("fors/node/v1"), nodeHash, sib))
        : keccak256(concatBytes(utf8("fors/node/v1"), sib, nodeHash));
      path >>= 1;
    }
    roots.push(nodeHash);
  }
  const got = keccak256(concatBytes(utf8("fors/pk/v1"), ...roots));
  return bytesToHex(got) === bytesToHex(pk);
}

export function hex32(b: Uint8Array): Hex {
  return bytesToHex(b);
}
