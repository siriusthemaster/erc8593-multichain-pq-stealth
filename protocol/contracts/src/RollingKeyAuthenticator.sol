// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IAuthenticator} from "./interfaces/IKeystore.sol";
import {KeyTree} from "./libraries/KeyTree.sol";
import {WotsPlus} from "./libraries/WotsPlus.sol";

interface IFrameModel {
    function frameCount() external view returns (uint256);
    function frameMode(uint256 index) external view returns (uint8);
    function frameTarget(uint256 index) external view returns (address);
    function frameData(uint256 index) external view returns (bytes memory);
    function frameValue(uint256 index) external view returns (uint256);
    function frameGas(uint256 index) external view returns (uint256);
    function currentFrame() external view returns (uint256);
    function txSender() external view returns (address);
    function inVerify() external view returns (bool);
    function inSender() external view returns (bool);
}

/// @title RollingKeyAuthenticator
/// @notice Stateful EIP-8571 authenticator. The key in force sits at keccak256(account || id).
/// @dev `authenticate` of a bare hash returns zero: a one-time key cannot sign a message that
///      does not roll. `authenticateTransaction` is the modeled EIP-8141 path. It reads the
///      current key and accepts only when a later SENDER frame calls `roll(id, next)` with a
///      next key that is neither zero nor the key that signed.
///
///      Frame inspection reads `IFrameModel`. Foundry has no EIP-8141 opcodes, so that model is
///      local. The slot layout matches ERC-7562 associated storage: keccak256(abi.encode(account, id)).
///
///      `roll(id, 0)` retires the id. A retired id cannot be installed again.
contract RollingKeyAuthenticator is IAuthenticator {
    bytes32 public constant RETIRED = bytes32(uint256(1));
    uint256 public constant ROLL_GAS = 50_000;
    bytes4 public constant ROLL_SELECTOR = 0x048da106; // roll(bytes32,bytes32)

    IFrameModel public immutable frameModel;

    event KeyRolled(address indexed account, bytes32 indexed id, bytes32 key);
    event KeyRetired(address indexed account, bytes32 indexed id);

    error RetiredId();
    error BadRoll();
    error SameKey();

    constructor(address frameModel_) {
        frameModel = IFrameModel(frameModel_);
    }

    function slotOf(address account, bytes32 id) public pure returns (bytes32) {
        return keccak256(abi.encode(account, id));
    }

    function keyOf(address account, bytes32 id) public view returns (bytes32 key) {
        bytes32 slot = slotOf(account, id);
        assembly ("memory-safe") {
            key := sload(slot)
        }
    }

    /// @notice One-time keys do not answer a bare hash. ERC-8593 rule 5.
    function authenticate(bytes32, bytes calldata) external pure returns (bytes32) {
        return bytes32(0);
    }

    /// @notice Modeled VERIFY check. `data` is abi.encode(id, nextKey, chainId, accountHint, digest, signature).
    /// @dev chainId and accountHint select the WOTS+ public seed. The first key of an account uses
    ///      accountHint = address(0), because the address depends on that key.
    ///      The following SENDER roll must install the same nextKey the signature covers.
    function authenticateTransaction(bytes calldata data) external view returns (bytes32 id) {
        if (address(frameModel) == address(0) || !frameModel.inVerify()) return bytes32(0);
        if (data.length < 32) return bytes32(0);
        (id) = abi.decode(data, (bytes32));
        if (id == bytes32(0)) return bytes32(0);

        uint256 current = frameModel.currentFrame();
        address sender = frameModel.txSender();
        if (frameModel.frameMode(current) != 1 || frameModel.frameTarget(current) != sender) return bytes32(0);

        bytes32 key = keyOf(sender, id);
        if (key == bytes32(0) || key == RETIRED) return bytes32(0);

        (, bytes32 nextKey, uint256 chainId, address accountHint, bytes32 digest, bytes memory signature) =
            abi.decode(data, (bytes32, bytes32, uint256, address, bytes32, bytes));
        if (chainId != block.chainid) return bytes32(0);
        if (accountHint != address(0) && accountHint != sender) return bytes32(0);
        if (nextKey == bytes32(0) || nextKey == RETIRED || nextKey == key) return bytes32(0);
        if (!_rollFrameFollows(current, id, key, nextKey)) return bytes32(0);

        bytes16 seed = WotsPlus.pubSeed(block.chainid, accountHint);
        if (KeyTree.recoverRoot(digest, seed, signature) != key) return bytes32(0);
        return id;
    }

    /// @notice Replace the caller's key. `next == 0` retires the id.
    /// @dev During a modeled SENDER frame the caller is the frame model, and the account is
    ///      the modeled sender. A direct call writes the caller's own slot.
    function roll(bytes32 id, bytes32 next) external {
        address account = msg.sender;
        if (address(frameModel) != address(0) && frameModel.inSender()) {
            // The only roll allowed inside a frame transaction is the one SENDER frame that calls
            // this authenticator from the frame model. A later roll, or a roll reached through the
            // account, is rejected.
            if (msg.sender != address(frameModel)) revert BadRoll();
            if (!_senderRollAllowed(id, next)) revert BadRoll();
            account = frameModel.txSender();
        }
        _roll(account, id, next);
    }

    function _senderRollAllowed(bytes32 id, bytes32 next) internal view returns (bool) {
        uint256 current = frameModel.currentFrame();
        if (!_isRollFrame(current, id, next)) return false;
        for (uint256 i = 0; i < current; i++) {
            if (frameModel.frameTarget(i) != address(this)) continue;
            bytes memory data = frameModel.frameData(i);
            if (data.length >= 4 && bytes4(data) == ROLL_SELECTOR) return false;
        }
        return true;
    }

    function _isRollFrame(uint256 index, bytes32 id, bytes32 next) internal view returns (bool) {
        if (frameModel.frameMode(index) != 2) return false;
        if (frameModel.frameTarget(index) != address(this)) return false;
        bytes memory data = frameModel.frameData(index);
        if (data.length != 68 || bytes4(data) != ROLL_SELECTOR) return false;
        bytes32 rollId;
        bytes32 rollNext;
        assembly ("memory-safe") {
            rollId := mload(add(data, 36))
            rollNext := mload(add(data, 68))
        }
        return rollId == id && rollNext == next;
    }

    function _roll(address account, bytes32 id, bytes32 next) internal {
        if (id == bytes32(0) || account == address(0)) revert BadRoll();
        bytes32 slot = slotOf(account, id);
        bytes32 current;
        assembly ("memory-safe") {
            current := sload(slot)
        }
        if (current == RETIRED) revert RetiredId();
        if (next == bytes32(0)) {
            if (current == bytes32(0)) revert BadRoll();
            assembly ("memory-safe") {
                sstore(slot, 1)
            }
            emit KeyRetired(account, id);
            return;
        }
        if (next == RETIRED) revert BadRoll();
        if (next == current) revert SameKey();
        assembly ("memory-safe") {
            sstore(slot, next)
        }
        emit KeyRolled(account, id, next);
    }

    function _rollFrameFollows(uint256 current, bytes32 id, bytes32 key, bytes32 signedNext) internal view returns (bool) {
        uint256 count = frameModel.frameCount();
        uint256 rollIndex = current + 1;
        while (rollIndex < count && frameModel.frameMode(rollIndex) == 1) {
            unchecked {
                ++rollIndex;
            }
        }
        if (rollIndex >= count) return false;
        if (frameModel.frameMode(rollIndex) != 2) return false;
        if (frameModel.frameTarget(rollIndex) != address(this)) return false;
        if (frameModel.frameValue(rollIndex) != 0) return false;
        if (frameModel.frameGas(rollIndex) < ROLL_GAS) return false;
        bytes memory data = frameModel.frameData(rollIndex);
        if (data.length != 68) return false;
        if (bytes4(data) != ROLL_SELECTOR) return false;
        bytes32 rollId;
        bytes32 next;
        assembly ("memory-safe") {
            rollId := mload(add(data, 36))
            next := mload(add(data, 68))
        }
        if (rollId != id) return false;
        if (next != signedNext) return false;
        if (next == bytes32(0) || next == key || next == RETIRED) return false;
        return true;
    }
}
