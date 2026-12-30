// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {AccountFactory} from "../src/AccountFactory.sol";
import {DirectStorageAccount} from "../src/DirectStorageAccount.sol";
import {FrameModel} from "../src/FrameModel.sol";
import {ReferenceKeystore} from "../src/ReferenceKeystore.sol";
import {RollingAccount} from "../src/RollingAccount.sol";
import {RollingKeyAuthenticator} from "../src/RollingKeyAuthenticator.sol";
import {KeyTree} from "../src/libraries/KeyTree.sol";
import {WotsPlus} from "../src/libraries/WotsPlus.sol";
import {Signer} from "./helpers/Signer.sol";

contract GasTarget {
    function ping() external {}
}

/// @notice Gas breakdown and 20-run medians. Inputs share the same call shape.
contract GasTest is Test {
    ReferenceKeystore keystore;
    FrameModel frames;
    RollingKeyAuthenticator authenticator;
    AccountFactory factory;
    GasTarget target;
    bytes32 recoveryPk;

    bytes32 constant MASTER = keccak256("gas-master");
    bytes32 constant RECOVERY_SEED = keccak256("gas-recovery");
    uint256 constant RUNS = 20;

    function setUp() public {
        keystore = new ReferenceKeystore();
        frames = new FrameModel();
        authenticator = new RollingKeyAuthenticator(address(frames));
        factory = new AccountFactory(address(keystore), address(authenticator), address(frames));
        target = new GasTarget();
        recoveryPk = Signer.forsPk(RECOVERY_SEED);
    }

    function _leafSeeds(bytes32 master, uint256 chainId) internal pure returns (bytes32[4] memory seeds) {
        for (uint256 i = 0; i < 4; i++) {
            seeds[i] = keccak256(abi.encodePacked(bytes("erc8593/first/v1"), master, chainId, uint8(i)));
        }
    }

    function _laterSeeds(bytes32 master, address account) internal view returns (bytes32[4] memory seeds) {
        for (uint256 i = 0; i < 4; i++) {
            seeds[i] = keccak256(abi.encodePacked(bytes("erc8593/key/v1"), master, block.chainid, account, uint64(1), uint8(i)));
        }
    }

    function _root0(bytes32 master) internal view returns (bytes32) {
        return Signer.treeRoot(_leafSeeds(master, block.chainid), WotsPlus.pubSeed(block.chainid, address(0)));
    }

    function _root1(bytes32 master, address account) internal view returns (bytes32) {
        return Signer.treeRoot(_laterSeeds(master, account), WotsPlus.pubSeed(block.chainid, account));
    }

    function _median(uint256[] memory values) internal pure returns (uint256) {
        for (uint256 i = 1; i < values.length; i++) {
            uint256 v = values[i];
            uint256 j = i;
            while (j > 0 && values[j - 1] > v) {
                values[j] = values[j - 1];
                j--;
            }
            values[j] = v;
        }
        return values[values.length / 2];
    }

    function test_gasBreakdownAndMedians() public {
        bytes memory data = abi.encodeCall(GasTarget.ping, ());
        uint256[] memory associated = new uint256[](RUNS);
        uint256[] memory direct = new uint256[](RUNS);
        uint256[] memory verifyAssociated = new uint256[](RUNS);
        uint256[] memory verifyDirect = new uint256[](RUNS);
        uint256[] memory treeOnly = new uint256[](RUNS);

        for (uint256 i = 0; i < RUNS; i++) {
            vm.pauseGasMetering();
            bytes32 master = keccak256(abi.encode(MASTER, i));
            bytes32 first = _root0(master);
            RollingAccount account = RollingAccount(payable(factory.createAccount(first, recoveryPk)));
            DirectStorageAccount directAccount = DirectStorageAccount(payable(factory.createDirect(first, recoveryPk)));

            bytes32 nextA = _root1(master, address(account));
            bytes32 digestA = account.callDigest(address(target), 0, data, nextA, 50_000, 1);
            bytes memory sigA =
                Signer.treeSign(_leafSeeds(master, block.chainid), WotsPlus.pubSeed(block.chainid, address(0)), 0, digestA);
            FrameModel.Frame[] memory prefix = new FrameModel.Frame[](2);
            prefix[0] = FrameModel.Frame({
                mode: 1,
                target: address(account),
                data: abi.encodeCall(RollingAccount.validate, (address(target), 0, data, nextA, 50_000, 1, bytes(""))),
                value: 0,
                gasLimit: 8_000_000
            });
            prefix[1] = FrameModel.Frame({
                mode: 2,
                target: address(authenticator),
                data: abi.encodeCall(RollingKeyAuthenticator.roll, (account.KEY_ID(), nextA)),
                value: 0,
                gasLimit: 200_000
            });
            bytes32 frameDigestA = account.frameCallDigest(
                address(target), 0, data, nextA, 50_000, 1, account.hashFrameList(prefix)
            );
            bytes memory frameSigA = Signer.treeSign(
                _leafSeeds(master, block.chainid), WotsPlus.pubSeed(block.chainid, address(0)), 0, frameDigestA
            );
            prefix[0].data = abi.encodeCall(RollingAccount.validate, (address(target), 0, data, nextA, 50_000, 1, frameSigA));

            bytes32 nextD = _root1(master, address(directAccount));
            bytes32 digestD = directAccount.callDigest(address(target), 0, data, nextD, 50_000, 1);
            bytes memory sigD =
                Signer.treeSign(_leafSeeds(master, block.chainid), WotsPlus.pubSeed(block.chainid, address(0)), 0, digestD);
            vm.resumeGasMetering();

            uint256 gTree = gasleft();
            KeyTree.recoverRoot(digestA, WotsPlus.pubSeed(block.chainid, address(0)), sigA);
            treeOnly[i] = gTree - gasleft();

            (, uint256 verifyGasA) = frames.runVerify(address(account), prefix);
            verifyAssociated[i] = verifyGasA;

            uint256 gVerifyD = gasleft();
            directAccount.verifySpend(address(target), 0, data, nextD, 50_000, 1, sigD);
            verifyDirect[i] = gVerifyD - gasleft();

            uint256 gA = gasleft();
            account.execute(address(target), 0, data, nextA, 50_000, 1, sigA);
            associated[i] = gA - gasleft();

            uint256 gD = gasleft();
            directAccount.execute(address(target), 0, data, nextD, 50_000, 1, sigD);
            direct[i] = gD - gasleft();
        }

        emit log_named_uint("runs", RUNS);
        emit log_named_uint("median_tree_recover_gas", _median(treeOnly));
        emit log_named_uint("median_associated_validate_gas", _median(verifyAssociated));
        emit log_named_uint("median_direct_verify_gas", _median(verifyDirect));
        emit log_named_uint("median_associated_execute_gas", _median(associated));
        emit log_named_uint("median_direct_execute_gas", _median(direct));
        emit log_named_uint("max_verify_gas", 100_000);
        emit log_named_uint("tree_signature_bytes", KeyTree.SIG_LENGTH);

        assertEq(KeyTree.SIG_LENGTH, 2209);
        assertGt(_median(associated), 0);
        assertGt(_median(direct), 0);
    }

    function test_identicalValidateInputsTwentyTimes() public {
        bytes32 first = _root0(MASTER);
        RollingAccount account = RollingAccount(payable(factory.createAccount(first, recoveryPk)));
        DirectStorageAccount directAccount = DirectStorageAccount(payable(factory.createDirect(first, recoveryPk)));
        bytes memory data = abi.encodeCall(GasTarget.ping, ());
        bytes32 nextA = _root1(MASTER, address(account));
        bytes32 nextD = _root1(MASTER, address(directAccount));
        bytes memory sigD = Signer.treeSign(
            _leafSeeds(MASTER, block.chainid),
            WotsPlus.pubSeed(block.chainid, address(0)),
            0,
            directAccount.callDigest(address(target), 0, data, nextD, 50_000, 1)
        );

        FrameModel.Frame[] memory prefix = new FrameModel.Frame[](2);
        prefix[0] = FrameModel.Frame({
            mode: 1,
            target: address(account),
            data: abi.encodeCall(RollingAccount.validate, (address(target), 0, data, nextA, 50_000, 1, bytes(""))),
            value: 0,
            gasLimit: 8_000_000
        });
        prefix[1] = FrameModel.Frame({
            mode: 2,
            target: address(authenticator),
            data: abi.encodeCall(RollingKeyAuthenticator.roll, (account.KEY_ID(), nextA)),
            value: 0,
            gasLimit: 200_000
        });
        bytes memory sigA = Signer.treeSign(
            _leafSeeds(MASTER, block.chainid),
            WotsPlus.pubSeed(block.chainid, address(0)),
            0,
            account.frameCallDigest(address(target), 0, data, nextA, 50_000, 1, account.hashFrameList(prefix))
        );
        prefix[0].data = abi.encodeCall(RollingAccount.validate, (address(target), 0, data, nextA, 50_000, 1, sigA));

        uint256[] memory associated = new uint256[](RUNS);
        uint256[] memory direct = new uint256[](RUNS);
        for (uint256 i = 0; i < RUNS; i++) {
            (, uint256 verifyGasA) = frames.runVerify(address(account), prefix);
            associated[i] = verifyGasA;
            uint256 gD = gasleft();
            directAccount.verifySpend(address(target), 0, data, nextD, 50_000, 1, sigD);
            direct[i] = gD - gasleft();
        }
        emit log_named_uint("identical_validate_runs", RUNS);
        emit log_named_uint("median_identical_associated_validate_gas", _median(associated));
        emit log_named_uint("median_identical_direct_verify_gas", _median(direct));
        assertGt(_median(associated), 0);
        assertGt(_median(direct), 0);
    }

    function test_executeBreakdownOnce() public {
        bytes32 first = _root0(MASTER);
        RollingAccount account = RollingAccount(payable(factory.createAccount(first, recoveryPk)));
        DirectStorageAccount directAccount = DirectStorageAccount(payable(factory.createDirect(first, recoveryPk)));
        bytes memory data = abi.encodeCall(GasTarget.ping, ());
        bytes32 nextA = _root1(MASTER, address(account));
        bytes32 digestA = account.callDigest(address(target), 0, data, nextA, 50_000, 1);
        bytes memory sigA =
            Signer.treeSign(_leafSeeds(MASTER, block.chainid), WotsPlus.pubSeed(block.chainid, address(0)), 0, digestA);
        bytes32 nextD = _root1(MASTER, address(directAccount));
        bytes memory sigD = Signer.treeSign(
            _leafSeeds(MASTER, block.chainid),
            WotsPlus.pubSeed(block.chainid, address(0)),
            0,
            directAccount.callDigest(address(target), 0, data, nextD, 50_000, 1)
        );

        uint256 gDigest = gasleft();
        account.callDigest(address(target), 0, data, nextA, 50_000, 1);
        uint256 digestGas = gDigest - gasleft();

        uint256 gTree = gasleft();
        KeyTree.recoverRoot(digestA, WotsPlus.pubSeed(block.chainid, address(0)), sigA);
        uint256 treeGas = gTree - gasleft();

        uint256 gKey = gasleft();
        authenticator.keyOf(address(account), account.KEY_ID());
        uint256 keyGas = gKey - gasleft();

        uint256 gPing = gasleft();
        target.ping();
        uint256 pingGas = gPing - gasleft();

        uint256 gA = gasleft();
        account.execute(address(target), 0, data, nextA, 50_000, 1, sigA);
        uint256 executeA = gA - gasleft();

        uint256 gD = gasleft();
        directAccount.execute(address(target), 0, data, nextD, 50_000, 1, sigD);
        uint256 executeD = gD - gasleft();

        emit log_named_uint("breakdown_call_digest_gas", digestGas);
        emit log_named_uint("breakdown_tree_recover_gas", treeGas);
        emit log_named_uint("breakdown_authenticator_keyOf_gas", keyGas);
        emit log_named_uint("breakdown_inner_ping_gas", pingGas);
        emit log_named_uint("breakdown_associated_execute_gas", executeA);
        emit log_named_uint("breakdown_direct_execute_gas", executeD);
        assertGt(executeA, treeGas);
        assertGt(executeD, 0);
    }
}
