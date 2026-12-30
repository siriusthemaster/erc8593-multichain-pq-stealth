// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IKeystore} from "./interfaces/IKeystore.sol";
import {IRollingKeyAccount} from "./interfaces/IRollingKeyAccount.sol";
import {RollingKeyAuthenticator} from "./RollingKeyAuthenticator.sol";
import {FrameModel} from "./FrameModel.sol";
import {Fors} from "./libraries/Fors.sol";
import {KeyTree} from "./libraries/KeyTree.sol";
import {WotsPlus} from "./libraries/WotsPlus.sol";

/// @title RollingAccount
/// @notice ERC-8593 account whose key in force lives in the EIP-8571 associated-storage authenticator.
/// @dev The next key is inside the signed message. The key rolls before the external call, and a
///      failed call still rolls. The rolling key does not answer ERC-1271.
contract RollingAccount is IRollingKeyAccount {
    bytes32 public constant CALL_TAG = keccak256("RollingAccount.call");
    bytes32 public constant CANCEL_TAG = keccak256("RollingAccount.cancel");
    bytes32 public constant RECOVER_TAG = keccak256("RollingAccount.recover");
    bytes32 public constant KEY_ID = keccak256("erc8593/rolling-key/v1");
    bytes32 public constant KEY_SCHEME = keccak256("WOTS+-keccak256/w16/n32/tree4");
    bytes32 public constant RECOVERY_SCHEME = keccak256("FORS-keccak256/k16/a12/n32");
    uint256 public constant SIGNATURES_PER_KEY = 4;
    /// @dev Last recovery count whose FORS coverage bound stays at or above 128 classical bits.
    uint256 public constant RECOVERY_BUDGET = 16;

    IKeystore public immutable keystore;
    RollingKeyAuthenticator public immutable authenticator;
    FrameModel public immutable frameModel;
    address public immutable factory;
    bytes32 public immutable recoveryKey_;
    bytes32 public immutable firstKey;
    /// @dev Public seed hint of the first key. Native accounts use address(0) until the first roll,
    ///      because the CREATE2 address depends on that key. Later keys use this account.
    bool public immutable foreignFirstKey;

    uint64 public sequence;
    uint256 public recoveries;
    bool public initialized;

    error BadSignature();
    error InsufficientGas();
    error NotFactory();
    error AlreadyInitialized();
    error NotReady();
    error Retired();
    error BudgetExhausted();
    error CallMismatch();
    error CallFailed();

    constructor(
        address keystore_,
        address authenticator_,
        address frameModel_,
        address factory_,
        bytes32 firstKey_,
        bytes32 recoveryKey__,
        bool foreignFirstKey_
    ) {
        keystore = IKeystore(keystore_);
        authenticator = RollingKeyAuthenticator(authenticator_);
        frameModel = FrameModel(frameModel_);
        factory = factory_;
        firstKey = firstKey_;
        recoveryKey_ = recoveryKey__;
        foreignFirstKey = foreignFirstKey_;
    }

    receive() external payable {}

    function initialize() external {
        if (msg.sender != factory) revert NotFactory();
        if (initialized) revert AlreadyInitialized();
        initialized = true;
        authenticator.roll(KEY_ID, firstKey);
        IKeystore(address(keystore)).addSigner(KEY_ID, bytes12(0), address(authenticator));
    }

    function keyState() public view returns (bytes32 key, uint64 seq) {
        return (authenticator.keyOf(address(this), KEY_ID), sequence);
    }

    function keyScheme() external pure returns (bytes32) {
        return KEY_SCHEME;
    }

    function signaturesPerKey() external pure returns (uint256) {
        return SIGNATURES_PER_KEY;
    }

    function recoveryKey() external view returns (bytes32) {
        return recoveryKey_;
    }

    function recoveryScheme() external pure returns (bytes32) {
        return RECOVERY_SCHEME;
    }

    function recoveryBudget() external pure returns (uint256) {
        return RECOVERY_BUDGET;
    }

    /// @notice Address mixed into the WOTS+ public seed of the key in force.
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

    function cancelDigest(bytes32 nextKey, uint256 maxFeePerGas) public view returns (bytes32) {
        return keccak256(abi.encode(CANCEL_TAG, block.chainid, address(this), sequence, nextKey, maxFeePerGas));
    }

    function recoverDigest(bytes32 newKey) public view returns (bytes32) {
        return keccak256(abi.encode(RECOVER_TAG, block.chainid, address(this), sequence, newKey));
    }

    /// @notice Digest for the frame path. The full frame list is inside the signed message.
    /// @dev The VERIFY calldata signature is omitted from the frame hash, otherwise the signature
    ///      would have to commit to itself. Every other frame field is included.
    function frameCallDigest(
        address to,
        uint256 value,
        bytes calldata data,
        bytes32 nextKey,
        uint256 gasFloor,
        uint256 maxFeePerGas,
        bytes32 framesHash
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                CALL_TAG,
                block.chainid,
                address(this),
                sequence,
                to,
                value,
                keccak256(data),
                nextKey,
                gasFloor,
                maxFeePerGas,
                framesHash
            )
        );
    }

    /// @notice Hash a frame list. A `validate` signature is omitted from the hash.
    function hashFrameList(FrameModel.Frame[] calldata frames) public pure returns (bytes32) {
        bytes32 acc = keccak256("RollingAccount.frames");
        for (uint256 i = 0; i < frames.length; i++) {
            acc = keccak256(
                abi.encode(
                    acc,
                    frames[i].mode,
                    frames[i].target,
                    _frameDataHash(frames[i].data),
                    frames[i].value,
                    frames[i].gasLimit
                )
            );
        }
        return acc;
    }

    function _liveFrameHash() internal view returns (bytes32) {
        uint256 n = frameModel.frameCount();
        bytes32 acc = keccak256("RollingAccount.frames");
        for (uint256 i = 0; i < n; i++) {
            acc = keccak256(
                abi.encode(
                    acc,
                    frameModel.frameMode(i),
                    frameModel.frameTarget(i),
                    _frameDataHash(frameModel.frameData(i)),
                    frameModel.frameValue(i),
                    frameModel.frameGas(i)
                )
            );
        }
        return acc;
    }

    /// @dev Hash frame calldata. A `validate` signature is omitted, otherwise the signature would commit to itself.
    function _frameDataHash(bytes memory data) internal pure returns (bytes32) {
        if (data.length < 4 || bytes4(data) != this.validate.selector) return keccak256(data);
        (address to, uint256 value, bytes memory inner, bytes32 nextKey, uint256 gasFloor, uint256 maxFeePerGas,) =
            abi.decode(_withoutSelector(data), (address, uint256, bytes, bytes32, uint256, uint256, bytes));
        return keccak256(abi.encode(this.validate.selector, to, value, keccak256(inner), nextKey, gasFloor, maxFeePerGas));
    }

    /// @notice Ordinary transaction path. Validation may write, so the account rolls in the same call.
    function execute(
        address to,
        uint256 value,
        bytes calldata data,
        bytes32 nextKey,
        uint256 gasFloor,
        uint256 maxFeePerGas,
        bytes calldata signature
    ) external payable returns (bool success, bytes memory result) {
        bytes32 digest = callDigest(to, value, data, nextKey, gasFloor, maxFeePerGas);
        _accept(digest, nextKey, signature);
        if (gasleft() < gasFloor) revert InsufficientGas();
        (success, result) = to.call{value: value}(data);
    }

    function cancel(bytes32 nextKey, uint256 maxFeePerGas, bytes calldata signature) external {
        bytes32 digest = cancelDigest(nextKey, maxFeePerGas);
        _accept(digest, nextKey, signature);
    }

    /// @notice Read-only VERIFY entry used by the frame model.
    /// @dev The digest is recomputed from the call fields, so the signature covers this call and this next key.
    function validate(
        address to,
        uint256 value,
        bytes calldata data,
        bytes32 nextKey,
        uint256 gasFloor,
        uint256 maxFeePerGas,
        bytes calldata signature
    ) external view returns (bytes32) {
        if (nextKey == bytes32(0) || nextKey == authenticator.RETIRED()) return bytes32(0);
        (bytes32 key,) = keyState();
        if (key == bytes32(0) || key == authenticator.RETIRED()) return bytes32(0);
        bytes32 digest = frameCallDigest(to, value, data, nextKey, gasFloor, maxFeePerGas, _liveFrameHash());
        // The authenticator recovers the tree signature. Recovering it here as well would
        // double the VERIFY cost. A call outside the frame model makes the authenticator return zero.
        bytes memory auth = abi.encodePacked(
            address(authenticator), abi.encode(KEY_ID, nextKey, block.chainid, seedAccount(), digest, signature)
        );
        (bytes32 id, bytes12 config) = keystore.authenticateTransaction(address(this), auth);
        // The reference keystore stores an empty config for this full key. A non-empty config is a different row.
        if (config != bytes12(0)) return bytes32(0);
        return id;
    }

    /// @notice Forward a call after a modeled frame roll. A failed call does not undo the roll.
    /// @dev The relayed call must match the call fields approved in the VERIFY frame.
    function relay(address to, uint256 value, bytes calldata data) external returns (bool success, bytes memory result) {
        if (msg.sender != address(frameModel) || !frameModel.inSender() || frameModel.txSender() != address(this)) {
            revert NotReady();
        }
        if (frameModel.verifyTarget() != address(this)) revert CallMismatch();
        (address signedTo, uint256 signedValue, bytes memory signedData,,, uint256 signedFloor,) = abi.decode(
            _withoutSelector(frameModel.verifyData()), (address, uint256, bytes, bytes32, uint256, uint256, bytes)
        );
        if (signedTo != to || signedValue != value || keccak256(signedData) != keccak256(data)) revert CallMismatch();
        if (gasleft() < signedFloor) revert InsufficientGas();
        (success, result) = to.call{value: value}(data);
        if (!success) revert CallFailed();
    }

    function _withoutSelector(bytes memory data) internal pure returns (bytes memory out) {
        if (data.length < 4) revert CallMismatch();
        uint256 len = data.length - 4;
        out = new bytes(len);
        assembly ("memory-safe") {
            mcopy(add(out, 32), add(data, 36), len)
        }
    }

    /// @notice After a modeled SENDER roll, record the new sequence. The frame model is the caller.
    function finishRoll(bytes32 nextKey) external {
        if (msg.sender != address(frameModel) || !frameModel.inSender() || frameModel.txSender() != address(this)) {
            revert NotReady();
        }
        (bytes32 key,) = keyState();
        if (key != nextKey) revert BadSignature();
        unchecked {
            ++sequence;
        }
    }

    function recover(bytes32 newKey, bytes calldata signature) external {
        if (!initialized) revert NotReady();
        if (recoveries >= RECOVERY_BUDGET) revert BudgetExhausted();
        if (newKey == bytes32(0) || newKey == authenticator.RETIRED()) revert BadSignature();
        if (!Fors.verify(recoverDigest(newKey), recoveryKey_, signature)) revert BadSignature();
        uint64 seq = sequence;
        unchecked {
            ++sequence;
            ++recoveries;
        }
        authenticator.roll(KEY_ID, newKey);
        emit Recovered(seq, newKey);
    }

    /// @notice ERC-1271 is refused for the rolling key. ERC-8593 rule 5.
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }

    function _accept(bytes32 digest, bytes32 nextKey, bytes calldata signature) internal {
        if (!initialized) revert NotReady();
        if (nextKey == bytes32(0) || nextKey == authenticator.RETIRED()) revert BadSignature();
        (bytes32 key,) = keyState();
        if (key == authenticator.RETIRED()) revert Retired();
        bytes16 seed = WotsPlus.pubSeed(block.chainid, seedAccount());
        if (KeyTree.recoverRoot(digest, seed, signature) != key) revert BadSignature();
        unchecked {
            ++sequence;
        }
        authenticator.roll(KEY_ID, nextKey);
    }
}
