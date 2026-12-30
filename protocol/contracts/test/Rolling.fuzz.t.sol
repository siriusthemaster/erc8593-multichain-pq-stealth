// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {FrameModel} from "../src/FrameModel.sol";
import {RollingKeyAuthenticator} from "../src/RollingKeyAuthenticator.sol";

contract RollingFuzzTest is Test {
    RollingKeyAuthenticator authenticator;

    function setUp() public {
        authenticator = new RollingKeyAuthenticator(address(new FrameModel()));
    }

    function testFuzz_rollWritesOnlyCallerSlot(address caller, bytes32 id, bytes32 next) public {
        vm.assume(caller != address(0) && id != bytes32(0));
        vm.assume(next != bytes32(0) && next != authenticator.RETIRED());
        vm.prank(caller);
        authenticator.roll(id, next);
        assertEq(authenticator.keyOf(caller, id), next);
        if (caller != address(this)) {
            assertEq(authenticator.keyOf(address(this), id), bytes32(0));
        }
    }

    function testFuzz_retiredIdRejectsAnyNext(address caller, bytes32 id, bytes32 next) public {
        vm.assume(caller != address(0) && id != bytes32(0));
        vm.assume(next != bytes32(0) && next != authenticator.RETIRED());
        vm.startPrank(caller);
        authenticator.roll(id, next);
        authenticator.roll(id, bytes32(0));
        vm.expectRevert(RollingKeyAuthenticator.RetiredId.selector);
        authenticator.roll(id, keccak256(abi.encode(next, uint256(1))));
        vm.stopPrank();
        assertEq(authenticator.keyOf(caller, id), authenticator.RETIRED());
    }
}
