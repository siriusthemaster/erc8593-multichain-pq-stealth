/**
 * Two local anvil chains. Chain A holds the native account. Chain B receives funds at the
 * chain A address, then deployAndRecover installs a key derived for chain B and that address.
 */
import { spawn } from "node:child_process";
import { spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { keccak256, bytesToHex } from "../sdk/src/bytes.ts";
import { keyRoot } from "../sdk/src/derive.ts";
import { Wallet } from "../sdk/src/wallet.ts";

function sh(cmd: string, args: string[], cwd?: string): string {
  const r = spawnSync(cmd, args, { encoding: "utf8", cwd, env: process.env });
  if (r.status !== 0) throw new Error(`${cmd} ${args.join(" ")}\n${r.stderr || r.stdout}`);
  return (r.stdout || "").trim();
}

async function wait(port: number) {
  for (let i = 0; i < 50; i++) {
    const r = spawnSync("cast", ["chain-id", "--rpc-url", `http://127.0.0.1:${port}`], { encoding: "utf8" });
    if (r.status === 0) return;
    await new Promise((res) => setTimeout(res, 200));
  }
  throw new Error("anvil did not start on " + port);
}

async function main() {
  const a = spawn("anvil", ["--port", "18546", "--chain-id", "31337", "--silent"], { stdio: "ignore" });
  const b = spawn("anvil", ["--port", "18547", "--chain-id", "31338", "--silent"], { stdio: "ignore" });
  try {
    await wait(18546);
    await wait(18547);
    const contracts = join(import.meta.dirname, "..", "contracts");
    sh("forge", ["build"], contracts);
    const pk = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

    const deployAll = (port: number) => {
      const url = `http://127.0.0.1:${port}`;
      const dep = (name: string, args: string[] = []) => {
        const out = sh("forge", ["create", name, "--rpc-url", url, "--private-key", pk, "--broadcast", "--json", ...(args.length ? ["--constructor-args", ...args] : [])], contracts);
        return (JSON.parse(out) as { deployedTo: string }).deployedTo;
      };
      const keystore = dep("src/ReferenceKeystore.sol:ReferenceKeystore");
      const frames = dep("src/FrameModel.sol:FrameModel");
      const auth = dep("src/RollingKeyAuthenticator.sol:RollingKeyAuthenticator", [frames]);
      const factory = dep("src/AccountFactory.sol:AccountFactory", [keystore, auth, frames]);
      return { url, factory };
    };

    const chainA = deployAll(18546);
    const chainB = deployAll(18547);
    const master = keccak256(new TextEncoder().encode("two-chain-master-seed-32-bytes!"));
    const recoveryMaster = keccak256(new TextEncoder().encode("two-chain-recovery-seed-32byte"));
    const dir = mkdtempSync(join(tmpdir(), "two-"));
    const wallet = new Wallet(master, recoveryMaster, join(dir, "state.json"), { fresh: true });

    const firstA = wallet.expectedKey(31337n, "0x0000000000000000000000000000000000000000", 0n);
    const recoveryPk = wallet.recoveryPublicKey();
    sh("cast", ["send", chainA.factory, "createAccount(bytes32,bytes32)", firstA, recoveryPk, "--rpc-url", chainA.url, "--private-key", pk]);
    const accountA = sh("cast", ["call", chainA.factory, "predict(bytes32,bytes32,bool)(address)", firstA, recoveryPk, "false", "--rpc-url", chainA.url]);

    // Funds sent to the chain A address on chain B.
    const foreign = sh("cast", ["call", chainB.factory, "predict(bytes32,bytes32,bool)(address)", firstA, recoveryPk, "false", "--rpc-url", chainB.url]);
    if (foreign.toLowerCase() !== accountA.toLowerCase()) {
      throw new Error(`chain B address ${foreign} differs from chain A address ${accountA}`);
    }
    sh("cast", ["send", foreign, "--value", "1ether", "--rpc-url", chainB.url, "--private-key", pk]);
    sh("cast", ["send", chainB.factory, "createAccount(bytes32,bytes32)", firstA, recoveryPk, "--rpc-url", chainB.url, "--private-key", pk]);

    // Wallet refuses to sign on chain B with chain A's first key.
    let refused = false;
    try {
      wallet.sign({
        kind: "call",
        chainId: 31338n,
        account: foreign,
        sequence: 0n,
        to: foreign,
        value: 0n,
        data: "0x",
        nextKey: ("0x" + "11".repeat(32)) as `0x${string}`,
        gasFloor: 1n,
        maxFeePerGas: 1n,
      }, 31337n, 0n, firstA);
    } catch {
      refused = true;
    }
    if (!refused) throw new Error("wallet signed chain B with chain A key");

    // The chain B account holds chain A's first key. A chain A signature must not execute there.
    const nextB = bytesToHex(keyRoot(master, 31338n, foreign, 1n));
    const chainASig = wallet.sign({
      kind: "call",
      chainId: 31337n,
      account: accountA,
      sequence: 0n,
      to: accountA,
      value: 0n,
      data: "0x",
      nextKey: bytesToHex(keyRoot(master, 31337n, accountA, 1n)),
      gasFloor: 50_000n,
      maxFeePerGas: 1n,
    }, 31337n, 0n, firstA);
    const rejected = spawnSync("cast", [
      "send", foreign,
      "execute(address,uint256,bytes,bytes32,uint256,uint256,bytes)",
      foreign, "0", "0x", nextB, "50000", "1", chainASig.signature,
      "--rpc-url", chainB.url, "--private-key", pk,
    ], { encoding: "utf8" });
    if (rejected.status === 0) throw new Error("chain B accepted chain A's first key");

    const newKey = bytesToHex(keyRoot(master, 31338n, foreign, 1n));
    const sig = wallet.recover(31338n, foreign, 0n, newKey);
    sh("cast", [
      "send", chainB.factory, "deployAndRecover(bytes32,bytes32,bytes32,bytes)",
      firstA, recoveryPk, newKey, sig,
      "--rpc-url", chainB.url, "--private-key", pk,
    ]);
    const state = sh("cast", ["call", foreign, "keyState()(bytes32,uint64)", "--rpc-url", chainB.url]);
    const bal = sh("cast", ["balance", foreign, "--rpc-url", chainB.url]);

    // Gas of one execute on chain A, associated storage versus direct storage.
    sh("cast", ["send", chainA.factory, "createDirect(bytes32,bytes32)", firstA, recoveryPk, "--rpc-url", chainA.url, "--private-key", pk]);
    const directAddr = sh("cast", [
      "call", chainA.factory,
      "predictDirect(bytes32,bytes32)(address)", firstA, recoveryPk,
      "--rpc-url", chainA.url,
    ]);
    sh("cast", ["send", directAddr, "--value", "1ether", "--rpc-url", chainA.url, "--private-key", pk]);
    const nextA = bytesToHex(keyRoot(master, 31337n, accountA, 1n));
    const nextD = bytesToHex(keyRoot(master, 31337n, directAddr, 1n));
    const sigA = wallet.sign({
      kind: "call",
      chainId: 31337n,
      account: accountA,
      sequence: 0n,
      to: accountA,
      value: 0n,
      data: "0x",
      nextKey: nextA,
      gasFloor: 50_000n,
      maxFeePerGas: 1n,
    }, 31337n, 0n, firstA);
    // Direct account uses the same first key and sequence, but a different address, so it needs its own signature.
    const directWalletDir = mkdtempSync(join(tmpdir(), "direct-"));
    const directWallet = new Wallet(master, recoveryMaster, join(directWalletDir, "state.json"), { fresh: true });
    const sigD = directWallet.sign({
      kind: "call",
      chainId: 31337n,
      account: directAddr,
      sequence: 0n,
      to: directAddr,
      value: 0n,
      data: "0x",
      nextKey: nextD,
      gasFloor: 50_000n,
      maxFeePerGas: 1n,
    }, 31337n, 0n, firstA);
    const receiptA = sh("cast", [
      "send", accountA,
      "execute(address,uint256,bytes,bytes32,uint256,uint256,bytes)",
      accountA, "0", "0x", nextA, "50000", "1", sigA.signature,
      "--rpc-url", chainA.url, "--private-key", pk, "--json",
    ]);
    const receiptD = sh("cast", [
      "send", directAddr,
      "execute(address,uint256,bytes,bytes32,uint256,uint256,bytes)",
      directAddr, "0", "0x", nextD, "50000", "1", sigD.signature,
      "--rpc-url", chainA.url, "--private-key", pk, "--json",
    ]);
    const gasA = (JSON.parse(receiptA) as { gasUsed: string }).gasUsed;
    const gasD = (JSON.parse(receiptD) as { gasUsed: string }).gasUsed;
    console.log(JSON.stringify({
      accountA,
      foreign,
      state,
      balanceWei: bal,
      walletRefusedChainAKeyOnB: refused,
      contractRejectedChainAKeyOnB: true,
      associatedStorageExecuteGasUsed: gasA,
      directStorageExecuteGasUsed: gasD,
      treeSignatureBytes: (chainASig.signature.length - 2) / 2,
    }, null, 2));
  } finally {
    a.kill("SIGTERM");
    b.kill("SIGTERM");
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
