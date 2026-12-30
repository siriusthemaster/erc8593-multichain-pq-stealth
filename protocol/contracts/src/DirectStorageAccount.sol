// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IRollingKeyAccount} from "./interfaces/IRollingKeyAccount.sol";
import {Fors} from "./libraries/Fors.sol";
import {KeyTree} from "./libraries/KeyTree.sol";
import {WotsPlus} from "./libraries/WotsPlus.sol";

/// @title DirectStorageAccount
/// @notice Same rolling-key rules, with the key in the account's own storage. Used for the gas comparison.
contract DirectStorageAccount is IRollingKeyAccount {
    bytes32 public constant CALL_TAG = keccak256("RollingAccount.call");
    bytes32 public constant RECOVER_TAG = keccak256("RollingAccount.recover");
    bytes32 public constant RETIRED = bytes32(uint256(1));

    address public immutable factory;
    bytes32 public immutable recoveryKey_;
    bytes32 public immutable firstKey;

    bytes32 public key;
    uint64 public sequence;
    uint256 public recoveries;
    bool public initialized;

    error BadSignature();
    error InsufficientGas();
    error NotFactory();
    error AlreadyInitialized();
    error NotReady();
    error BudgetExhausted();

    constructor(address factory_, bytes32 firstKey_, bytes32 recoveryKey__) {
        factory = factory_;
        firstKey = firstKey_;
        recoveryKey_ = recoveryKey__;
    }

    receive() external payable {}

    function initialize() external {
        if (msg.sender != factory) revert NotFactory();
        if (initialized) revert AlreadyInitialized();
        initialized = true;
        key = firstKey;
    }

    function keyState() external view returns (bytes32, uint64) {
        return (key, sequence);
    }

    function keyScheme() external pure returns (bytes32) {
        return keccak256("WOTS+-keccak256/w16/n32/tree4");
    }

    function signaturesPerKey() external pure returns (uint256) {
        return 4;
    }

    function recoveryKey() external view returns (bytes32) {
        return recoveryKey_;
    }

    function recoveryScheme() external pure returns (bytes32) {
        return keccak256("FORS-keccak256/k16/a12/n32");
    }

    function recoveryBudget() external pure returns (uint256) {
        return 16;
    }

    function seedAccount() public view returns (address) {
        if (sequence == 0 && recoveries == 0) return address(0);
        return address(this);
    }

    function callDigest(
        address to,
        uint256 value,
        bytes calldata data,
        bytes32 nextKey,
        uint256 gasFloor,
        uint256 maxFeePerGas
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(CALL_TAG, block.chainid, address(this), sequence, to, value, keccak256(data), nextKey, gasFloor, maxFeePerGas)
        );
    }

    function recoverDigest(bytes32 newKey) public view returns (bytes32) {
        return keccak256(abi.encode(RECOVER_TAG, block.chainid, address(this), sequence, newKey));
    }

    /// @notice Signature check that reads only this account. Used to measure verification gas.
    function verifySpend(
        address to,
        uint256 value,
        bytes calldata data,
        bytes32 nextKey,
        uint256 gasFloor,
        uint256 maxFeePerGas,
        bytes calldata signature
    ) external view returns (bool) {
        if (!initialized) return false;
        if (nextKey == bytes32(0) || nextKey == RETIRED) return false;
        bytes32 digest = callDigest(to, value, data, nextKey, gasFloor, maxFeePerGas);
        bytes16 seed = WotsPlus.pubSeed(block.chainid, seedAccount());
        return KeyTree.recoverRoot(digest, seed, signature) == key;
    }

    function execute(
        address to,
        uint256 value,
        bytes calldata data,
        bytes32 nextKey,
        uint256 gasFloor,
        uint256 maxFeePerGas,
        bytes calldata signature
    ) external payable returns (bool success, bytes memory result) {
        if (!initialized) revert NotReady();
        if (nextKey == bytes32(0) || nextKey == RETIRED) revert BadSignature();
        bytes32 digest = callDigest(to, value, data, nextKey, gasFloor, maxFeePerGas);
        bytes16 seed = WotsPlus.pubSeed(block.chainid, seedAccount());
        if (KeyTree.recoverRoot(digest, seed, signature) != key) revert BadSignature();
        key = nextKey;
        unchecked {
            ++sequence;
        }
        if (gasleft() < gasFloor) revert InsufficientGas();
        (success, result) = to.call{value: value}(data);
    }

    function recover(bytes32 newKey, bytes calldata signature) external {
        if (!initialized) revert NotReady();
        if (recoveries >= 16) revert BudgetExhausted();
        if (newKey == bytes32(0) || newKey == RETIRED) revert BadSignature();
        if (!Fors.verify(recoverDigest(newKey), recoveryKey_, signature)) revert BadSignature();
        key = newKey;
        emit Recovered(sequence, newKey);
        unchecked {
            ++sequence;
            ++recoveries;
        }
    }

    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }
}
