/**
 * Recovery from empty state using keys alone, after 2000+ blocks.
 * Forks mainnet when MAINNET_RPC is reachable. The local fork uses chain id 1.
 * Sends nothing to the public network.
 */
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { keccak256, bytesToHex } from "../sdk/src/bytes.ts";
import { deriveStealthKeys, derivePayment, prepareReceive, scanPayment, type DeploymentConfig } from "../sdk/src/stealth.ts";
import { Wallet } from "../sdk/src/wallet.ts";
import { keyRoot } from "../sdk/src/derive.ts";

process.env.PATH = `${process.env.PATH ?? ""}:/home/ubuntu/.foundry/bin:/home/ubuntu/.local/bin`;

const RPC = process.env.MAINNET_RPC ?? "https://ethereum.publicnode.com";
const PORT = 18545;
const CHAIN_ID = 1n;

function sh(cmd: string, args: string[], opts: { cwd?: string } = {}): string {
  const r = spawnSync(cmd, args, { encoding: "utf8", cwd: opts.cwd, env: process.env });
  if (r.status !== 0) {
    throw new Error(`${cmd} ${args.join(" ")} failed: ${r.stderr || r.stdout}`);
  }
  return (r.stdout || "").trim();
}

async function rpc(method: string, params: unknown[] = []): Promise<unknown> {
  const res = await fetch(`http://127.0.0.1:${PORT}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const body = (await res.json()) as { result?: unknown; error?: { message: string } };
  if (body.error) throw new Error(body.error.message);
  return body.result;
}

async function main() {
  const fork = process.env.SKIP_FORK !== "1";
  const args = ["--port", String(PORT), "--chain-id", "1", "--silent"];
  if (fork) args.push("--fork-url", RPC);
  const anvil = spawn("anvil", args, { stdio: "ignore" });
  try {
    for (let i = 0; i < 80; i++) {
      try {
        await rpc("eth_chainId");
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 250));
      }
    }
    const chainHex = (await rpc("eth_chainId")) as string;
    if (BigInt(chainHex) !== CHAIN_ID) throw new Error("fork chain id is not 1: " + chainHex);
    const block0 = BigInt((await rpc("eth_blockNumber")) as string);
    console.log(JSON.stringify({ fork, rpc: fork ? RPC : null, chainId: CHAIN_ID.toString(), startBlock: block0.toString() }));

    const contracts = join(import.meta.dirname, "..", "contracts");
    const pk = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    const deployer = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

    const deploy = (name: string, ctor: string[] = []) => {
      const out = sh("forge", ["create", name, "--rpc-url", `http://127.0.0.1:${PORT}`, "--private-key", pk, "--broadcast", "--json", ...(ctor.length ? ["--constructor-args", ...ctor] : [])], { cwd: contracts });
      const parsed = JSON.parse(out) as { deployedTo: string };
      return parsed.deployedTo;
    };

    sh("forge", ["build"], { cwd: contracts });
    const keystore = deploy("src/ReferenceKeystore.sol:ReferenceKeystore");
    const frames = deploy("src/FrameModel.sol:FrameModel");
    const auth = deploy("src/RollingKeyAuthenticator.sol:RollingKeyAuthenticator", [frames]);
    const factory = deploy("src/AccountFactory.sol:AccountFactory", [keystore, auth, frames]);
    const announcer = deploy("src/StealthAnnouncer.sol:StealthAnnouncer");
    const factoryCode = (await rpc("eth_getCode", [factory, "latest"])) as string;
    const factoryCodeHash = bytesToHex(keccak256(Uint8Array.from(Buffer.from(factoryCode.slice(2), "hex"))));
    const artifact = JSON.parse(readFileSync(join(contracts, "out", "RollingAccount.sol", "RollingAccount.json"), "utf8")) as {
      bytecode: { object: string };
    };
    const cfg: DeploymentConfig = {
      chainId: CHAIN_ID,
      factory,
      factoryCodeHash,
      keystore,
      authenticator: auth,
      frameModel: frames,
      accountCreationCode: artifact.bytecode.object as `0x${string}`,
    };

    const master = keccak256(new TextEncoder().encode("anvil-recovery-master-seed-32b"));
    const recoveryMaster = keccak256(new TextEncoder().encode("anvil-recovery-fors-seed-32byte"));
    const dir = mkdtempSync(join(tmpdir(), "recover-"));
    const wallet = new Wallet(master, recoveryMaster, join(dir, "live.json"), { fresh: true });
    const first = wallet.expectedKey(CHAIN_ID, "0x0000000000000000000000000000000000000000", 0n);
    const recoveryPk = wallet.recoveryPublicKey();
    sh("cast", [
      "send", factory, "createAccount(bytes32,bytes32)", first, recoveryPk,
      "--rpc-url", `http://127.0.0.1:${PORT}`, "--private-key", pk,
    ]);
    const predicted = sh("cast", ["call", factory, "predict(bytes32,bytes32,bool)(address)", first, recoveryPk, "false", "--rpc-url", `http://127.0.0.1:${PORT}`]);

    const stealthMaster = keccak256(new TextEncoder().encode("anvil-stealth-master-seed-32by"));
    const keys = deriveStealthKeys(stealthMaster, "ML-KEM-1024");
    const sender = keccak256(new TextEncoder().encode("anvil-stealth-sender-key-32byt"));
    const payment = derivePayment(keys.metaAddress, cfg, prepareReceive(keys, 0, cfg), sender, sender);
    const predictedStealth = sh("cast", [
      "call", factory, "predict(bytes32,bytes32,bool)(address)", payment.firstKey, payment.recoveryKey, "false",
      "--rpc-url", `http://127.0.0.1:${PORT}`,
    ]);
    if (predictedStealth.toLowerCase() !== payment.receiveAddress.toLowerCase()) {
      throw new Error(`CREATE2 mismatch: factory ${predictedStealth} wallet ${payment.receiveAddress}`);
    }
    sh("cast", ["send", payment.receiveAddress, "--value", "1ether", "--rpc-url", `http://127.0.0.1:${PORT}`, "--private-key", pk]);
    sh("cast", [
      "send", announcer,
      "announce(uint8,address,bytes,bytes,uint8)",
      "3", payment.receiveAddress, bytesToHex(payment.senderPubKey), bytesToHex(payment.kemCiphertext), String(payment.viewTag),
      "--rpc-url", `http://127.0.0.1:${PORT}`, "--private-key", pk,
    ]);

    // Mine in batches. One 2000-block request can outlive the node fetch timeout.
    for (let mined = 0; mined < 2000; mined += 50) {
      await rpc("anvil_mine", ["0x32"]);
    }
    const block1 = BigInt((await rpc("eth_blockNumber")) as string);
    if (block1 - block0 < 2000n) throw new Error(`only mined ${block1 - block0} blocks`);

    const restoredDir = mkdtempSync(join(tmpdir(), "restored-"));
    const restored = new Wallet(master, recoveryMaster, join(restoredDir, "state.json"));
    const newKey = bytesToHex(keyRoot(master, CHAIN_ID, predicted, 1n));
    const sig = restored.recover(CHAIN_ID, predicted, 0n, newKey);
    sh("cast", [
      "send", predicted, "recover(bytes32,bytes)", newKey, sig,
      "--rpc-url", `http://127.0.0.1:${PORT}`, "--private-key", pk,
    ]);
    const state = sh("cast", ["call", predicted, "keyState()(bytes32,uint64)", "--rpc-url", `http://127.0.0.1:${PORT}`]);
    if (!state.toLowerCase().includes(newKey.slice(2).toLowerCase())) {
      throw new Error("recovery did not install the derived key: " + state);
    }

    const foreign = new Wallet(master, keccak256(new TextEncoder().encode("foreign-recovery-seed-32-bytes")), join(restoredDir, "foreign.json"), { fresh: true });
    const foreignSig = foreign.recover(CHAIN_ID, predicted, 1n, bytesToHex(keyRoot(master, CHAIN_ID, predicted, 2n)));
    const bad = spawnSync("cast", [
      "send", predicted, "recover(bytes32,bytes)", bytesToHex(keyRoot(master, CHAIN_ID, predicted, 2n)), foreignSig,
      "--rpc-url", `http://127.0.0.1:${PORT}`, "--private-key", pk,
    ], { encoding: "utf8" });
    if (bad.status === 0) throw new Error("foreign recovery key was accepted");

    const logs = await rpc("eth_getLogs", [{
      address: announcer,
      fromBlock: "0x" + block0.toString(16),
      toBlock: "latest",
    }]) as { data: string; topics: string[] }[];
    if (logs.length < 1) throw new Error("no announcement logs");
    const hit = scanPayment(keys, payment, cfg);
    if (!hit) throw new Error("stealth scan failed");
    const bal = BigInt((await rpc("eth_getBalance", [payment.receiveAddress, "latest"])) as string);
    if (bal === 0n) throw new Error("stealth balance missing");
    const foreignKeys = deriveStealthKeys(keccak256(new TextEncoder().encode("foreign-stealth-master-32bytes!")));
    if (scanPayment(foreignKeys, payment, cfg) !== null) throw new Error("foreign stealth key matched");

    sh("cast", [
      "send", factory, "createAccount(bytes32,bytes32)", hit.firstKey, hit.recoveryKey,
      "--rpc-url", `http://127.0.0.1:${PORT}`, "--private-key", pk,
    ]);
    const stealthDir = mkdtempSync(join(tmpdir(), "stealth-"));
    const stealthWallet = new Wallet(hit.rollingMaster, hit.recoveryMaster, join(stealthDir, "state.json"), { fresh: true });
    const stealthNext = stealthWallet.expectedKey(CHAIN_ID, payment.receiveAddress, 1n);
    const spend = stealthWallet.sign({
      kind: "call",
      chainId: CHAIN_ID,
      account: payment.receiveAddress,
      sequence: 0n,
      to: deployer,
      value: 10n ** 17n,
      data: "0x",
      nextKey: stealthNext,
      gasFloor: 50_000n,
      maxFeePerGas: 1n,
    }, CHAIN_ID, 0n, hit.firstKey);
    sh("cast", [
      "send", payment.receiveAddress,
      "execute(address,uint256,bytes,bytes32,uint256,uint256,bytes)",
      deployer, (10n ** 17n).toString(), "0x", stealthNext, "50000", "1", spend.signature,
      "--rpc-url", `http://127.0.0.1:${PORT}`, "--private-key", pk,
    ]);
    const after = BigInt((await rpc("eth_getBalance", [payment.receiveAddress, "latest"])) as string);
    if (after >= bal) throw new Error("rolling-key stealth spend did not move funds");

    console.log(JSON.stringify({
      ok: true,
      chainId: CHAIN_ID.toString(),
      blocks: (block1 - block0).toString(),
      account: predicted,
      stealth: payment.receiveAddress,
      recoveredKey: newKey,
      stealthSpent: true,
      announcer,
      factory,
      deployer,
    }));
  } finally {
    anvil.kill("SIGTERM");
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
