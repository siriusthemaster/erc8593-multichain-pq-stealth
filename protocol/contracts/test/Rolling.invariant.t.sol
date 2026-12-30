// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {AccountFactory} from "../src/AccountFactory.sol";
import {FrameModel} from "../src/FrameModel.sol";
import {ReferenceKeystore} from "../src/ReferenceKeystore.sol";
import {RollingAccount} from "../src/RollingAccount.sol";
import {RollingKeyAuthenticator} from "../src/RollingKeyAuthenticator.sol";
import {WotsPlus} from "../src/libraries/WotsPlus.sol";
import {Signer} from "./helpers/Signer.sol";

contract Handler is Test {
    RollingKeyAuthenticator public authenticator;
    RollingAccount public account;
    bytes32 public lastKey;
    bool public retired;

    constructor(RollingKeyAuthenticator authenticator_, RollingAccount account_) {
        authenticator = authenticator_;
        account = account_;
        (lastKey,) = account.keyState();
    }

    function roll(bytes32 next) external {
        if (retired || next == bytes32(0) || next == authenticator.RETIRED() || next == lastKey) return;
        bytes32 id = account.KEY_ID();
        vm.prank(address(account));
        authenticator.roll(id, next);
        lastKey = next;
    }

    function retire() external {
        if (retired) return;
        bytes32 id = account.KEY_ID();
        vm.prank(address(account));
        authenticator.roll(id, bytes32(0));
        retired = true;
        lastKey = authenticator.RETIRED();
    }

    function strangerRoll(bytes32 next) external {
        if (next == bytes32(0)) return;
        bytes32 id = account.KEY_ID();
        vm.prank(address(0xBAD));
        try authenticator.roll(id, next) {} catch {}
    }
}

contract RollingInvariantTest is StdInvariant, Test {
    Handler handler;
    RollingAccount account;
    RollingKeyAuthenticator authenticator;

    function setUp() public {
        ReferenceKeystore keystore = new ReferenceKeystore();
        FrameModel frames = new FrameModel();
        authenticator = new RollingKeyAuthenticator(address(frames));
        AccountFactory factory = new AccountFactory(address(keystore), address(authenticator), address(frames));
        bytes32 master = keccak256("rolling-master");
        bytes32[4] memory seeds;
        for (uint256 i = 0; i < 4; i++) {
            seeds[i] = keccak256(abi.encodePacked(bytes("erc8593/first/v1"), master, block.chainid, uint8(i)));
        }
        bytes32 first = Signer.treeRoot(seeds, WotsPlus.pubSeed(block.chainid, address(0)));
        account = RollingAccount(payable(factory.createAccount(first, keccak256("recovery-placeholder"))));
        handler = new Handler(authenticator, account);
        targetContract(address(handler));
    }

    function invariant_retiredStaysRetired() public view {
        if (handler.retired()) {
            assertEq(authenticator.keyOf(address(account), handler.account().KEY_ID()), authenticator.RETIRED());
        }
    }

    function invariant_strangerDidNotMoveAccountKey() public view {
        assertEq(authenticator.keyOf(address(account), handler.account().KEY_ID()), handler.lastKey());
    }
}
