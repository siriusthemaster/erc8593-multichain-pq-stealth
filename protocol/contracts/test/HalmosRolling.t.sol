// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {FrameModel} from "../src/FrameModel.sol";
import {RollingKeyAuthenticator} from "../src/RollingKeyAuthenticator.sol";

/// @notice Symbolic checks. Each check calls the real authenticator.
/// @dev Deployment uses CREATE so the checker does not depend on Foundry deploy cheats.
contract HalmosRollingTest is Test {
    RollingKeyAuthenticator authenticator;
    address constant ACCOUNT = address(0xA11CE);
    address constant STRANGER = address(0xB0B);
    bytes32 constant ID = keccak256("erc8593/rolling-key/v1");

    function setUp() public {
        address frames = _create(type(FrameModel).creationCode);
        authenticator = RollingKeyAuthenticator(_create(abi.encodePacked(type(RollingKeyAuthenticator).creationCode, abi.encode(frames))));
        vm.prank(ACCOUNT);
        authenticator.roll(ID, keccak256("key-0"));
    }

    function _create(bytes memory code) internal returns (address addr) {
        assembly ("memory-safe") {
            addr := create(0, add(code, 32), mload(code))
        }
        require(addr != address(0), "create");
    }

    /// @dev A stranger roll must not change the account slot.
    function check_strangerCannotOverwriteAccount(bytes32 next) public {
        vm.assume(next != bytes32(0) && next != authenticator.RETIRED());
        bytes32 before = authenticator.keyOf(ACCOUNT, ID);
        vm.prank(STRANGER);
        authenticator.roll(ID, next);
        assert(authenticator.keyOf(ACCOUNT, ID) == before);
        assert(authenticator.keyOf(STRANGER, ID) == next);
    }

    /// @dev After roll(id, 0) the id stays retired for every later next key.
    function check_retiredIdRejectsReuse(bytes32 next) public {
        vm.assume(next != bytes32(0) && next != authenticator.RETIRED() && next != keccak256("key-0"));
        vm.prank(ACCOUNT);
        authenticator.roll(ID, bytes32(0));
        vm.prank(ACCOUNT);
        try authenticator.roll(ID, next) {
            assert(false);
        } catch {
            assert(authenticator.keyOf(ACCOUNT, ID) == authenticator.RETIRED());
        }
    }

    /// @dev The key written by roll sits at keccak256(abi.encode(account, id)), not at another slot.
    function check_slotIsKeccakAccountId() public view {
        bytes32 slot = keccak256(abi.encode(ACCOUNT, ID));
        assert(vm.load(address(authenticator), slot) == keccak256("key-0"));
        assert(authenticator.keyOf(ACCOUNT, ID) == vm.load(address(authenticator), slot));
    }
}
