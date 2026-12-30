// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {AccountFactory} from "../src/AccountFactory.sol";
import {FrameModel} from "../src/FrameModel.sol";
import {ReferenceKeystore} from "../src/ReferenceKeystore.sol";
import {RollingAccount} from "../src/RollingAccount.sol";
import {RollingKeyAuthenticator} from "../src/RollingKeyAuthenticator.sol";
import {WotsPlus} from "../src/libraries/WotsPlus.sol";
import {Signer} from "./helpers/Signer.sol";

contract AttackTarget {
    uint256 public hits;

    function ping() external {
        hits += 1;
    }
}

/// @notice Adversarial cases around deploy, recover, and third-party key installation.
contract AttackTest is Test {
    ReferenceKeystore keystore;
    FrameModel frames;
    RollingKeyAuthenticator authenticator;
    AccountFactory factory;
    AttackTarget target;

    bytes32 constant MASTER = keccak256("rolling-master");
    bytes32 constant RECOVERY_SEED = keccak256("rolling-recovery");
    bytes32 recoveryPk;

    function setUp() public {
        keystore = new ReferenceKeystore();
        frames = new FrameModel();
        authenticator = new RollingKeyAuthenticator(address(frames));
        factory = new AccountFactory(address(keystore), address(authenticator), address(frames));
        target = new AttackTarget();
        recoveryPk = Signer.forsPk(RECOVERY_SEED);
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

    function test_frontRunDeployOnChainBStillRecovers() public {
        uint256 chainA = 31337;
        uint256 chainB = 31338;
        vm.chainId(chainA);
        bytes32 firstA = _root(chainA, address(0), 0);
        address predicted = factory.predict(firstA, recoveryPk, false);

        vm.chainId(chainB);
        vm.prank(address(0xBEEF));
        address front = factory.createAccount(firstA, recoveryPk);
        assertEq(front, predicted);
        (bytes32 keyBefore,) = RollingAccount(payable(front)).keyState();
        assertEq(keyBefore, firstA);

        bytes32 newKey = _root(chainB, predicted, 1);
        bytes32 digest = keccak256(abi.encode(keccak256("RollingAccount.recover"), chainB, predicted, uint64(0), newKey));
        bytes memory sig = Signer.forsSign(RECOVERY_SEED, digest);
        vm.prank(address(0xCAFE));
        address recovered = factory.deployAndRecover(firstA, recoveryPk, newKey, sig);
        assertEq(recovered, predicted);
        (bytes32 key, uint64 seq) = RollingAccount(payable(recovered)).keyState();
        assertEq(key, newKey);
        assertEq(seq, 1);
    }

    function test_thirdPartyCannotInstallAKey() public {
        bytes32 first = _root(block.chainid, address(0), 0);
        RollingAccount account = RollingAccount(payable(factory.createAccount(first, recoveryPk)));
        (bytes32 before,) = account.keyState();

        vm.prank(address(0xBEEF));
        vm.expectRevert(RollingAccount.NotFactory.selector);
        account.initialize();

        bytes32 id = account.KEY_ID();
        vm.prank(address(0xBEEF));
        authenticator.roll(id, keccak256("attacker-key"));
        (bytes32 afterKey,) = account.keyState();
        assertEq(afterKey, before);
        assertEq(authenticator.keyOf(address(0xBEEF), id), keccak256("attacker-key"));

        bytes32 newKey = _root(block.chainid, address(account), 1);
        bytes memory forged = Signer.forsSign(keccak256("other-recovery"), account.recoverDigest(newKey));
        vm.prank(address(0xBEEF));
        vm.expectRevert(RollingAccount.BadSignature.selector);
        account.recover(newKey, forged);
        (bytes32 still,) = account.keyState();
        assertEq(still, before);
    }

    function test_recoveryReplayIsRejected() public {
        bytes32 first = _root(block.chainid, address(0), 0);
        RollingAccount account = RollingAccount(payable(factory.createAccount(first, recoveryPk)));
        bytes32 newKey = _root(block.chainid, address(account), 1);
        bytes memory sig = Signer.forsSign(RECOVERY_SEED, account.recoverDigest(newKey));
        vm.prank(address(0xBEEF));
        account.recover(newKey, sig);
        vm.expectRevert(RollingAccount.BadSignature.selector);
        account.recover(newKey, sig);
        assertEq(account.recoveries(), 1);
        (bytes32 key, uint64 seq) = account.keyState();
        assertEq(key, newKey);
        assertEq(seq, 1);
    }

    function test_deployAndRecoverRejectsBadSignatureAndKeepsFirstKey() public {
        bytes32 first = _root(block.chainid, address(0), 0);
        address predicted = factory.predict(first, recoveryPk, false);
        bytes32 newKey = _root(block.chainid, predicted, 1);
        bytes memory bad = Signer.forsSign(keccak256("other-recovery"), keccak256("no"));
        vm.expectRevert(RollingAccount.BadSignature.selector);
        factory.deployAndRecover(first, recoveryPk, newKey, bad);
        // The failed call reverts the deployment too, so a bad signature cannot park a foreign first key.
        assertEq(predicted.code.length, 0);
    }

    function test_replayedDeployAndRecoverAfterSuccessFails() public {
        bytes32 first = _root(block.chainid, address(0), 0);
        address predicted = factory.predict(first, recoveryPk, false);
        bytes32 newKey = _root(block.chainid, predicted, 1);
        bytes32 digest = keccak256(abi.encode(keccak256("RollingAccount.recover"), block.chainid, predicted, uint64(0), newKey));
        bytes memory sig = Signer.forsSign(RECOVERY_SEED, digest);
        factory.deployAndRecover(first, recoveryPk, newKey, sig);
        vm.expectRevert(RollingAccount.BadSignature.selector);
        factory.deployAndRecover(first, recoveryPk, newKey, sig);
        (bytes32 key,) = RollingAccount(payable(predicted)).keyState();
        assertEq(key, newKey);
    }

    function test_callSignatureDoesNotVerifyAsRecoveryOrCancel() public {
        bytes32 first = _root(block.chainid, address(0), 0);
        RollingAccount account = RollingAccount(payable(factory.createAccount(first, recoveryPk)));
        bytes32 next = _root(block.chainid, address(account), 1);
        bytes memory data = abi.encodeCall(AttackTarget.ping, ());
        bytes32 digest = account.callDigest(address(target), 0, data, next, 50_000, 1);
        bytes memory sig =
            Signer.treeSign(_leafSeeds(block.chainid, address(0), 0), WotsPlus.pubSeed(block.chainid, address(0)), 0, digest);
        vm.expectRevert(RollingAccount.BadSignature.selector);
        account.cancel(next, 1, sig);
        vm.expectRevert();
        account.recover(next, sig);
        (bytes32 key, uint64 seq) = account.keyState();
        assertEq(key, first);
        assertEq(seq, 0);
    }

    function test_reorgThatUndoesARollRestoresThePreviousKey() public {
        bytes32 first = _root(block.chainid, address(0), 0);
        RollingAccount account = RollingAccount(payable(factory.createAccount(first, recoveryPk)));
        bytes32 next = _root(block.chainid, address(account), 1);
        bytes memory data = abi.encodeCall(AttackTarget.ping, ());
        bytes32 digest = account.callDigest(address(target), 0, data, next, 50_000, 1);
        bytes memory sig =
            Signer.treeSign(_leafSeeds(block.chainid, address(0), 0), WotsPlus.pubSeed(block.chainid, address(0)), 0, digest);

        uint256 snap = vm.snapshotState();
        account.execute(address(target), 0, data, next, 50_000, 1, sig);
        (bytes32 rolled, uint64 seq) = account.keyState();
        assertEq(rolled, next);
        assertEq(seq, 1);

        vm.revertToState(snap);
        (bytes32 restored, uint64 seq0) = account.keyState();
        assertEq(restored, first);
        assertEq(seq0, 0);
        // The same published signature is valid again for the same message after the reorg.
        account.execute(address(target), 0, data, next, 50_000, 1, sig);
        (bytes32 again,) = account.keyState();
        assertEq(again, next);
    }

    function test_recoverySignatureFromAnotherChainIsRejected() public {
        bytes32 first = _root(block.chainid, address(0), 0);
        RollingAccount account = RollingAccount(payable(factory.createAccount(first, recoveryPk)));
        bytes32 newKey = _root(block.chainid, address(account), 1);
        bytes32 foreignDigest =
            keccak256(abi.encode(keccak256("RollingAccount.recover"), uint256(1), address(account), uint64(0), newKey));
        bytes memory sig = Signer.forsSign(RECOVERY_SEED, foreignDigest);
        vm.expectRevert(RollingAccount.BadSignature.selector);
        account.recover(newKey, sig);
    }

    function test_thirdPartyMaySubmitAValidDeployAndRecover() public {
        bytes32 first = _root(block.chainid, address(0), 0);
        address predicted = factory.predict(first, recoveryPk, false);
        bytes32 newKey = _root(block.chainid, predicted, 1);
        bytes32 digest = keccak256(abi.encode(keccak256("RollingAccount.recover"), block.chainid, predicted, uint64(0), newKey));
        bytes memory sig = Signer.forsSign(RECOVERY_SEED, digest);
        vm.prank(address(0xBEEF));
        address account = factory.deployAndRecover(first, recoveryPk, newKey, sig);
        assertEq(account, predicted);
        (bytes32 key, uint64 seq) = RollingAccount(payable(account)).keyState();
        assertEq(key, newKey);
        assertEq(seq, 1);
    }

    function test_extraSenderRollCannotReplaceTheSignedKey() public {
        bytes32 first = _root(block.chainid, address(0), 0);
        RollingAccount account = RollingAccount(payable(factory.createAccount(first, recoveryPk)));
        bytes32 next = _root(block.chainid, address(account), 1);
        bytes32 attackerKey = keccak256("attacker-key");
        bytes memory data = abi.encodeCall(AttackTarget.ping, ());

        FrameModel.Frame[] memory honest = new FrameModel.Frame[](3);
        honest[0] = FrameModel.Frame({
            mode: 1,
            target: address(account),
            data: abi.encodeCall(RollingAccount.validate, (address(target), 0, data, next, 50_000, 1, bytes(""))),
            value: 0,
            gasLimit: 8_000_000
        });
        honest[1] = FrameModel.Frame({
            mode: 2,
            target: address(authenticator),
            data: abi.encodeCall(RollingKeyAuthenticator.roll, (account.KEY_ID(), next)),
            value: 0,
            gasLimit: 200_000
        });
        honest[2] = FrameModel.Frame({
            mode: 2,
            target: address(account),
            data: abi.encodeCall(RollingAccount.finishRoll, (next)),
            value: 0,
            gasLimit: 500_000
        });
        bytes32 honestDigest = account.frameCallDigest(
            address(target), 0, data, next, 50_000, 1, account.hashFrameList(honest)
        );
        bytes memory honestSig = Signer.treeSign(
            _leafSeeds(block.chainid, address(0), 0), WotsPlus.pubSeed(block.chainid, address(0)), 0, honestDigest
        );
        honest[0].data = abi.encodeCall(RollingAccount.validate, (address(target), 0, data, next, 50_000, 1, honestSig));

        FrameModel.Frame[] memory attacked = new FrameModel.Frame[](4);
        attacked[0] = honest[0];
        attacked[1] = honest[1];
        attacked[2] = honest[2];
        attacked[3] = FrameModel.Frame({
            mode: 2,
            target: address(authenticator),
            data: abi.encodeCall(RollingKeyAuthenticator.roll, (account.KEY_ID(), attackerKey)),
            value: 0,
            gasLimit: 200_000
        });
        vm.expectRevert(FrameModel.VerifyFailed.selector);
        frames.run(address(account), attacked);
        (bytes32 keyAfterAppend,) = account.keyState();
        assertEq(keyAfterAppend, first);

        // Even a signature over the longer list cannot install a second key. The second roll reverts
        // and the signed key stays in force.
        bytes32 attackedDigest = account.frameCallDigest(
            address(target), 0, data, next, 50_000, 1, account.hashFrameList(attacked)
        );
        bytes memory attackedSig = Signer.treeSign(
            _leafSeeds(block.chainid, address(0), 0), WotsPlus.pubSeed(block.chainid, address(0)), 0, attackedDigest
        );
        attacked[0].data = abi.encodeCall(RollingAccount.validate, (address(target), 0, data, next, 50_000, 1, attackedSig));
        assertFalse(frames.run(address(account), attacked));
        (bytes32 key, uint64 seq) = account.keyState();
        assertEq(key, next);
        assertEq(seq, 1);
        assertTrue(key != attackerKey);
    }

    function test_accountCannotRollThroughASenderFrame() public {
        bytes32 first = _root(block.chainid, address(0), 0);
        RollingAccount account = RollingAccount(payable(factory.createAccount(first, recoveryPk)));
        bytes32 next = _root(block.chainid, address(account), 1);
        bytes32 attackerKey = _root(block.chainid, address(account), 2);
        bytes memory data = abi.encodeCall(AttackTarget.ping, ());
        bytes32 newKey = attackerKey;
        bytes32 recoverDigest = account.recoverDigest(newKey);
        bytes memory recoverSig = Signer.forsSign(RECOVERY_SEED, recoverDigest);

        FrameModel.Frame[] memory frames_ = new FrameModel.Frame[](4);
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
            data: abi.encodeCall(RollingKeyAuthenticator.roll, (account.KEY_ID(), next)),
            value: 0,
            gasLimit: 200_000
        });
        frames_[2] = FrameModel.Frame({
            mode: 2,
            target: address(account),
            data: abi.encodeCall(RollingAccount.finishRoll, (next)),
            value: 0,
            gasLimit: 500_000
        });
        frames_[3] = FrameModel.Frame({
            mode: 2,
            target: address(account),
            data: abi.encodeCall(RollingAccount.recover, (newKey, recoverSig)),
            value: 0,
            gasLimit: 8_000_000
        });
        bytes32 digest = account.frameCallDigest(
            address(target), 0, data, next, 50_000, 1, account.hashFrameList(frames_)
        );
        bytes memory sig = Signer.treeSign(
            _leafSeeds(block.chainid, address(0), 0), WotsPlus.pubSeed(block.chainid, address(0)), 0, digest
        );
        frames_[0].data = abi.encodeCall(RollingAccount.validate, (address(target), 0, data, next, 50_000, 1, sig));
        assertFalse(frames.run(address(account), frames_));
        (bytes32 key, uint64 seq) = account.keyState();
        assertEq(key, next);
        assertEq(seq, 1);
        assertTrue(key != attackerKey);
        assertTrue(first != key);
    }

    function test_signatureForAnotherAccountIsRejected() public {
        bytes32 first = _root(block.chainid, address(0), 0);
        RollingAccount a = RollingAccount(payable(factory.createAccount(first, recoveryPk)));
        bytes32 otherRecovery = Signer.forsPk(keccak256("other-recovery-seed"));
        RollingAccount b = RollingAccount(payable(factory.createAccount(first, otherRecovery)));
        assertTrue(address(a) != address(b));
        bytes32 next = _root(block.chainid, address(a), 1);
        bytes memory data = abi.encodeCall(AttackTarget.ping, ());
        bytes32 digest = a.callDigest(address(target), 0, data, next, 50_000, 1);
        bytes memory sig =
            Signer.treeSign(_leafSeeds(block.chainid, address(0), 0), WotsPlus.pubSeed(block.chainid, address(0)), 0, digest);
        vm.expectRevert(RollingAccount.BadSignature.selector);
        b.execute(address(target), 0, data, next, 50_000, 1, sig);
    }
}
