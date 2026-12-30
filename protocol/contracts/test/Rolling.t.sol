// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {AccountFactory} from "../src/AccountFactory.sol";
import {DirectStorageAccount} from "../src/DirectStorageAccount.sol";
import {FrameModel} from "../src/FrameModel.sol";
import {ReferenceKeystore} from "../src/ReferenceKeystore.sol";
import {RollingAccount} from "../src/RollingAccount.sol";
import {RollingKeyAuthenticator} from "../src/RollingKeyAuthenticator.sol";
import {WotsPlus} from "../src/libraries/WotsPlus.sol";
import {Signer} from "./helpers/Signer.sol";

contract Target {
    uint256 public hits;
    bool public fail;

    function ping() external {
        if (fail) revert("no");
        hits += 1;
    }

    function setFail(bool v) external {
        fail = v;
    }
}

contract RollingTest is Test {
    ReferenceKeystore keystore;
    FrameModel frames;
    RollingKeyAuthenticator authenticator;
    AccountFactory factory;
    Target target;

    bytes32 constant MASTER = keccak256("rolling-master");
    bytes32 constant RECOVERY_SEED = keccak256("rolling-recovery");

    function setUp() public {
        keystore = new ReferenceKeystore();
        frames = new FrameModel();
        authenticator = new RollingKeyAuthenticator(address(frames));
        factory = new AccountFactory(address(keystore), address(authenticator), address(frames));
        target = new Target();
    }

    function _leafSeeds(uint256 chainId, address account, uint64 sequence) internal pure returns (bytes32[4] memory seeds) {
        for (uint256 i = 0; i < 4; i++) {
            if (sequence == 0 && account == address(0)) {
                seeds[i] = keccak256(abi.encodePacked(bytes("erc8593/first/v1"), MASTER, chainId, uint8(i)));
            } else {
                seeds[i] = keccak256(abi.encodePacked(bytes("erc8593/key/v1"), MASTER, chainId, account, sequence, uint8(i)));
            }
        }
    }

    function _root(uint256 chainId, address hint, uint64 sequence) internal pure returns (bytes32) {
        address seedAccount = sequence == 0 ? address(0) : hint;
        return Signer.treeRoot(_leafSeeds(chainId, hint, sequence), WotsPlus.pubSeed(chainId, seedAccount));
    }

    function _deployNative() internal returns (RollingAccount account, bytes32 recoveryPk) {
        uint256 chainId = block.chainid;
        bytes32 first = _root(chainId, address(0), 0);
        recoveryPk = Signer.forsPk(RECOVERY_SEED);
        account = RollingAccount(payable(factory.createAccount(first, recoveryPk)));
        vm.deal(address(account), 1 ether);
    }

    function test_executeRollsAndFailedCallStillRolls() public {
        (RollingAccount account,) = _deployNative();
        bytes32 next = _root(block.chainid, address(account), 1);
        bytes32 digest = account.callDigest(address(target), 0, abi.encodeCall(Target.ping, ()), next, 50_000, 1);
        bytes memory sig = Signer.treeSign(
            _leafSeeds(block.chainid, address(0), 0), WotsPlus.pubSeed(block.chainid, address(0)), 0, digest
        );
        target.setFail(true);
        (bool ok,) = account.execute(address(target), 0, abi.encodeCall(Target.ping, ()), next, 50_000, 1, sig);
        assertFalse(ok);
        (bytes32 key, uint64 seq) = account.keyState();
        assertEq(key, next);
        assertEq(seq, 1);
    }

    function test_replayOfRolledKeyIsRejected() public {
        (RollingAccount account,) = _deployNative();
        bytes32 next = _root(block.chainid, address(account), 1);
        bytes memory data = abi.encodeCall(Target.ping, ());
        bytes32 digest = account.callDigest(address(target), 0, data, next, 50_000, 1);
        bytes memory sig =
            Signer.treeSign(_leafSeeds(block.chainid, address(0), 0), WotsPlus.pubSeed(block.chainid, address(0)), 0, digest);
        account.execute(address(target), 0, data, next, 50_000, 1, sig);
        vm.expectRevert(RollingAccount.BadSignature.selector);
        account.execute(address(target), 0, data, next, 50_000, 1, sig);
    }

    function test_erc1271RefusesRollingKey() public {
        (RollingAccount account,) = _deployNative();
        assertEq(account.isValidSignature(bytes32(uint256(1)), hex"00"), bytes4(0xffffffff));
    }

    function test_retiredIdCannotBeReused() public {
        (RollingAccount account,) = _deployNative();
        bytes32 id = account.KEY_ID();
        vm.prank(address(account));
        authenticator.roll(id, bytes32(0));
        vm.prank(address(account));
        vm.expectRevert(RollingKeyAuthenticator.RetiredId.selector);
        authenticator.roll(id, keccak256("again"));
    }

    function test_strangerCannotRollAnotherAccount() public {
        (RollingAccount account,) = _deployNative();
        bytes32 id = account.KEY_ID();
        (bytes32 before,) = account.keyState();
        vm.prank(address(0xBEEF));
        authenticator.roll(id, keccak256("stolen"));
        (bytes32 afterKey,) = account.keyState();
        assertEq(afterKey, before);
        assertEq(authenticator.keyOf(address(0xBEEF), id), keccak256("stolen"));
    }

    function test_slotIsAssociatedStorage() public {
        (RollingAccount account,) = _deployNative();
        bytes32 slot = keccak256(abi.encode(address(account), account.KEY_ID()));
        assertEq(authenticator.slotOf(address(account), account.KEY_ID()), slot);
        (bytes32 key,) = account.keyState();
        assertEq(vm.load(address(authenticator), slot), key);
    }

    function test_recoverInstallsNewKey() public {
        (RollingAccount account,) = _deployNative();
        bytes32 newKey = _root(block.chainid, address(account), 1);
        bytes32 digest = account.recoverDigest(newKey);
        bytes memory sig = Signer.forsSign(RECOVERY_SEED, digest);
        account.recover(newKey, sig);
        (bytes32 key, uint64 seq) = account.keyState();
        assertEq(key, newKey);
        assertEq(seq, 1);
        assertEq(account.recoveries(), 1);
    }

    function test_accountRecoveryBudgetStopsAtConfiguredLimit() public {
        (RollingAccount account,) = _deployNative();
        vm.pauseGasMetering();
        for (uint64 i = 0; i < 16; i++) {
            bytes32 newKey = keccak256(abi.encode("budget", i));
            bytes memory sig = Signer.forsSign(RECOVERY_SEED, account.recoverDigest(newKey));
            account.recover(newKey, sig);
        }
        vm.resumeGasMetering();
        bytes32 extra = keccak256("budget-extra");
        bytes memory extraSig = Signer.forsSign(RECOVERY_SEED, account.recoverDigest(extra));
        vm.expectRevert(RollingAccount.BudgetExhausted.selector);
        account.recover(extra, extraSig);
        assertEq(account.recoveries(), 16);
        assertEq(account.recoveryBudget(), 16);
    }

    function test_foreignRecoverySignatureRejected() public {
        (RollingAccount account,) = _deployNative();
        bytes32 newKey = _root(block.chainid, address(account), 1);
        bytes memory sig = Signer.forsSign(keccak256("other-recovery"), account.recoverDigest(newKey));
        vm.expectRevert(RollingAccount.BadSignature.selector);
        account.recover(newKey, sig);
    }

    function test_deployAndRecoverOnSecondChainId() public {
        // Same factory logic, second chain id modeled with vm.chainId.
        uint256 chainA = 31337;
        uint256 chainB = 31338;
        vm.chainId(chainA);
        bytes32 firstA = _root(chainA, address(0), 0);
        bytes32 recoveryPk = Signer.forsPk(RECOVERY_SEED);
        address predicted = factory.predict(firstA, recoveryPk, false);

        vm.chainId(chainB);
        bytes32 newKey = _root(chainB, predicted, 1);
        // Recovery digest binds chain B and the predicted account. Sequence is still 0.
        bytes32 digest = keccak256(abi.encode(keccak256("RollingAccount.recover"), chainB, predicted, uint64(0), newKey));
        bytes memory sig = Signer.forsSign(RECOVERY_SEED, digest);
        address account = factory.deployAndRecover(firstA, recoveryPk, newKey, sig);
        assertEq(account, predicted);
        (bytes32 key, uint64 seq) = RollingAccount(payable(account)).keyState();
        assertEq(key, newKey);
        assertEq(seq, 1);

        // Chain A first key must not verify after recovery.
        bytes32 next = _root(chainB, account, 2);
        bytes memory data = abi.encodeCall(Target.ping, ());
        bytes32 callDigest = RollingAccount(payable(account)).callDigest(address(target), 0, data, next, 50_000, 1);
        bytes memory bad = Signer.treeSign(_leafSeeds(chainA, address(0), 0), WotsPlus.pubSeed(chainB, address(0)), 0, callDigest);
        vm.expectRevert(RollingAccount.BadSignature.selector);
        RollingAccount(payable(account)).execute(address(target), 0, data, next, 50_000, 1, bad);
    }

    function _frameSig(RollingAccount account, bytes32 next, bytes memory data, FrameModel.Frame[] memory frames_)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = account.frameCallDigest(
            address(target), 0, data, next, 50_000, 1, account.hashFrameList(frames_)
        );
        return Signer.treeSign(
            _leafSeeds(block.chainid, address(0), 0), WotsPlus.pubSeed(block.chainid, address(0)), 0, digest
        );
    }

    function test_framePathRequiresSenderRoll() public {
        (RollingAccount account,) = _deployNative();
        bytes32 next = _root(block.chainid, address(account), 1);
        bytes memory data = abi.encodeCall(Target.ping, ());

        FrameModel.Frame[] memory missing = new FrameModel.Frame[](2);
        missing[0] = FrameModel.Frame({
            mode: 1,
            target: address(account),
            data: abi.encodeCall(RollingAccount.validate, (address(target), 0, data, next, 50_000, 1, bytes(""))),
            value: 0,
            gasLimit: 8_000_000
        });
        missing[1] = FrameModel.Frame({
            mode: 2,
            target: address(account),
            data: abi.encodeCall(RollingAccount.finishRoll, (next)),
            value: 0,
            gasLimit: 500_000
        });
        bytes memory missingSig = _frameSig(account, next, data, missing);
        missing[0].data = abi.encodeCall(RollingAccount.validate, (address(target), 0, data, next, 50_000, 1, missingSig));
        vm.expectRevert(FrameModel.VerifyFailed.selector);
        frames.run(address(account), missing);

        FrameModel.Frame[] memory full = new FrameModel.Frame[](4);
        full[0] = FrameModel.Frame({
            mode: 1,
            target: address(account),
            data: abi.encodeCall(RollingAccount.validate, (address(target), 0, data, next, 50_000, 1, bytes(""))),
            value: 0,
            gasLimit: 8_000_000
        });
        full[1] = FrameModel.Frame({
            mode: 2,
            target: address(authenticator),
            data: abi.encodeCall(RollingKeyAuthenticator.roll, (account.KEY_ID(), next)),
            value: 0,
            gasLimit: 200_000
        });
        full[2] = missing[1];
        full[3] = FrameModel.Frame({
            mode: 2,
            target: address(account),
            data: abi.encodeCall(RollingAccount.relay, (address(target), 0, data)),
            value: 0,
            gasLimit: 1_500_000
        });
        bytes memory sig = _frameSig(account, next, data, full);
        full[0].data = abi.encodeCall(RollingAccount.validate, (address(target), 0, data, next, 50_000, 1, sig));
        assertTrue(frames.run(address(account), full));
        assertEq(target.hits(), 1);
        (bytes32 key, uint64 seq) = account.keyState();
        assertEq(key, next);
        assertEq(seq, 1);
    }

    function test_framePathRejectsRollOfUnsignedNextKey() public {
        (RollingAccount account,) = _deployNative();
        bytes32 next = _root(block.chainid, address(account), 1);
        bytes32 other = keccak256("unsigned-next");
        bytes memory data = abi.encodeCall(Target.ping, ());
        FrameModel.Frame[] memory frames_ = new FrameModel.Frame[](2);
        frames_[0] = FrameModel.Frame({
            mode: 1,
            target: address(account),
            data: abi.encodeCall(RollingAccount.validate, (address(target), 0, data, next, 50_000, 1, bytes(""))),
            value: 0,
            gasLimit: 8_000_000
        });
        frames_[1] = FrameModel.Frame({
            mode: 2,
            target: address(authenticator),
            data: abi.encodeCall(RollingKeyAuthenticator.roll, (account.KEY_ID(), other)),
            value: 0,
            gasLimit: 200_000
        });
        bytes memory sig = _frameSig(account, next, data, frames_);
        frames_[0].data = abi.encodeCall(RollingAccount.validate, (address(target), 0, data, next, 50_000, 1, sig));
        vm.expectRevert(FrameModel.VerifyFailed.selector);
        frames.run(address(account), frames_);
        (bytes32 key,) = account.keyState();
        assertEq(key, _root(block.chainid, address(0), 0));
    }

    function test_chainBRejectsChainAFirstKey() public {
        uint256 chainA = 31337;
        uint256 chainB = 31338;
        vm.chainId(chainA);
        bytes32 firstA = _root(chainA, address(0), 0);
        bytes32 recoveryPk = Signer.forsPk(RECOVERY_SEED);

        vm.chainId(chainB);
        RollingAccount account = RollingAccount(payable(factory.createAccount(firstA, recoveryPk)));
        vm.deal(address(account), 1 ether);
        bytes32 next = _root(chainB, address(account), 1);
        bytes memory data = abi.encodeCall(Target.ping, ());
        bytes32 digest = account.callDigest(address(target), 0, data, next, 50_000, 1);
        bytes memory sigA =
            Signer.treeSign(_leafSeeds(chainA, address(0), 0), WotsPlus.pubSeed(chainA, address(0)), 0, digest);
        vm.expectRevert(RollingAccount.BadSignature.selector);
        account.execute(address(target), 0, data, next, 50_000, 1, sigA);
    }

    function test_wrongNextKeyIsRejected() public {
        (RollingAccount account,) = _deployNative();
        bytes32 next = _root(block.chainid, address(account), 1);
        bytes32 other = _root(block.chainid, address(account), 2);
        bytes memory data = abi.encodeCall(Target.ping, ());
        bytes32 digest = account.callDigest(address(target), 0, data, next, 50_000, 1);
        bytes memory sig =
            Signer.treeSign(_leafSeeds(block.chainid, address(0), 0), WotsPlus.pubSeed(block.chainid, address(0)), 0, digest);
        vm.expectRevert(RollingAccount.BadSignature.selector);
        account.execute(address(target), 0, data, other, 50_000, 1, sig);
    }

    function test_gasFloorRevertLeavesKeyUnchanged() public {
        (RollingAccount account,) = _deployNative();
        bytes32 first = _root(block.chainid, address(0), 0);
        bytes32 next = _root(block.chainid, address(account), 1);
        bytes memory data = abi.encodeCall(Target.ping, ());
        uint256 floor = type(uint256).max;
        bytes32 digest = account.callDigest(address(target), 0, data, next, floor, 1);
        bytes memory sig =
            Signer.treeSign(_leafSeeds(block.chainid, address(0), 0), WotsPlus.pubSeed(block.chainid, address(0)), 0, digest);
        vm.expectRevert(RollingAccount.InsufficientGas.selector);
        account.execute(address(target), 0, data, next, floor, 1, sig);
        (bytes32 key, uint64 seq) = account.keyState();
        assertEq(key, first);
        assertEq(seq, 0);
    }

    function test_failedRelayKeepsRolledKey() public {
        (RollingAccount account,) = _deployNative();
        bytes32 next = _root(block.chainid, address(account), 1);
        bytes memory data = abi.encodeCall(Target.ping, ());
        target.setFail(true);

        FrameModel.Frame[] memory full = new FrameModel.Frame[](4);
        full[0] = FrameModel.Frame({
            mode: 1,
            target: address(account),
            data: abi.encodeCall(RollingAccount.validate, (address(target), 0, data, next, 50_000, 1, bytes(""))),
            value: 0,
            gasLimit: 8_000_000
        });
        full[1] = FrameModel.Frame({
            mode: 2,
            target: address(authenticator),
            data: abi.encodeCall(RollingKeyAuthenticator.roll, (account.KEY_ID(), next)),
            value: 0,
            gasLimit: 200_000
        });
        full[2] = FrameModel.Frame({
            mode: 2,
            target: address(account),
            data: abi.encodeCall(RollingAccount.finishRoll, (next)),
            value: 0,
            gasLimit: 500_000
        });
        full[3] = FrameModel.Frame({
            mode: 2,
            target: address(account),
            data: abi.encodeCall(RollingAccount.relay, (address(target), 0, data)),
            value: 0,
            gasLimit: 1_500_000
        });
        bytes memory sig = _frameSig(account, next, data, full);
        full[0].data = abi.encodeCall(RollingAccount.validate, (address(target), 0, data, next, 50_000, 1, sig));
        assertFalse(frames.run(address(account), full));
        (bytes32 key, uint64 seq) = account.keyState();
        assertEq(key, next);
        assertEq(seq, 1);
        assertEq(target.hits(), 0);
    }

    function test_directStorageExecute() public {
        bytes32 first = _root(block.chainid, address(0), 0);
        bytes32 recoveryPk = Signer.forsPk(RECOVERY_SEED);
        DirectStorageAccount account = DirectStorageAccount(payable(factory.createDirect(first, recoveryPk)));
        bytes32 next = _root(block.chainid, address(account), 1);
        bytes memory data = abi.encodeCall(Target.ping, ());
        bytes32 digest = account.callDigest(address(target), 0, data, next, 50_000, 1);
        bytes memory sig =
            Signer.treeSign(_leafSeeds(block.chainid, address(0), 0), WotsPlus.pubSeed(block.chainid, address(0)), 0, digest);
        account.execute(address(target), 0, data, next, 50_000, 1, sig);
        (bytes32 key, uint64 seq) = account.keyState();
        assertEq(key, next);
        assertEq(seq, 1);
    }

    function test_gasComparison() public {
        (RollingAccount associated,) = _deployNative();
        bytes32 first = _root(block.chainid, address(0), 0);
        DirectStorageAccount direct = DirectStorageAccount(payable(factory.createDirect(first, Signer.forsPk(RECOVERY_SEED))));

        bytes memory data = abi.encodeCall(Target.ping, ());
        bytes32 nextA = _root(block.chainid, address(associated), 1);
        bytes32 digestA = associated.callDigest(address(target), 0, data, nextA, 50_000, 1);
        bytes memory sigA =
            Signer.treeSign(_leafSeeds(block.chainid, address(0), 0), WotsPlus.pubSeed(block.chainid, address(0)), 0, digestA);

        bytes32 nextD = _root(block.chainid, address(direct), 1);
        bytes32 digestD = direct.callDigest(address(target), 0, data, nextD, 50_000, 1);
        bytes memory sigD =
            Signer.treeSign(_leafSeeds(block.chainid, address(0), 0), WotsPlus.pubSeed(block.chainid, address(0)), 0, digestD);

        uint256 g0 = gasleft();
        associated.execute(address(target), 0, data, nextA, 50_000, 1, sigA);
        uint256 associatedGas = g0 - gasleft();

        uint256 g1 = gasleft();
        direct.execute(address(target), 0, data, nextD, 50_000, 1, sigD);
        uint256 directGas = g1 - gasleft();

        emit log_named_uint("associated_storage_execute_gas", associatedGas);
        emit log_named_uint("direct_storage_execute_gas", directGas);
        assertGt(associatedGas, 0);
        assertGt(directGas, 0);
    }
}
