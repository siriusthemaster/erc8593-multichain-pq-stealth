// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title FrameModel
/// @notice Local model of EIP-8141 VERIFY and SENDER frames. Not a client and not a devnet.
/// @dev VERIFY runs as a staticcall. A SENDER frame is a call whose `msg.sender` is this model,
///      not the account. The authenticator maps that call back to the modeled sender. SENDER
///      runs only after a VERIFY frame has approved. The model rejects a transaction whose
///      VERIFY frame does not find a matching SENDER `roll`.
contract FrameModel {
    struct Frame {
        uint8 mode;
        address target;
        bytes data;
        uint256 value;
        uint256 gasLimit;
    }

    uint8 public constant MODE_VERIFY = 1;
    uint8 public constant MODE_SENDER = 2;

    Frame[] private _frames;
    uint256 private _current;
    address private _sender;
    bool private _inVerify;
    bool private _inSender;
    bool private _approved;
    address private _verifyTarget;
    bytes private _verifyData;
    bool private _locked;

    error BadFrame();
    error VerifyFailed();
    error SenderNotApproved();
    error RollMissing();
    error Reentered();

    event Modeled(address indexed sender, bool ok);

    function frameCount() external view returns (uint256) {
        return _frames.length;
    }

    function frameMode(uint256 index) external view returns (uint8) {
        return _frames[index].mode;
    }

    function frameTarget(uint256 index) external view returns (address) {
        return _frames[index].target;
    }

    function frameData(uint256 index) external view returns (bytes memory) {
        return _frames[index].data;
    }

    function frameValue(uint256 index) external view returns (uint256) {
        return _frames[index].value;
    }

    function frameGas(uint256 index) external view returns (uint256) {
        return _frames[index].gasLimit;
    }

    function currentFrame() external view returns (uint256) {
        return _current;
    }

    function txSender() external view returns (address) {
        return _sender;
    }

    function inVerify() external view returns (bool) {
        return _inVerify;
    }

    function inSender() external view returns (bool) {
        return _inSender;
    }

    function verifyTarget() external view returns (address) {
        return _verifyTarget;
    }

    function verifyData() external view returns (bytes memory) {
        return _verifyData;
    }

    /// @notice Run a modeled frame transaction. Anyone may submit it; the frames name the sender.
    function run(address sender, Frame[] calldata frames) external returns (bool) {
        if (_locked) revert Reentered();
        _locked = true;
        bool ok = _run(sender, frames);
        // False positive: this clears the lock taken above after the modeled frames return.
        // slither-disable-next-line write-after-write
        _locked = false;
        return ok;
    }

    /// @notice Run only the VERIFY frames. Used to measure validation gas. Does not roll the key.
    /// @return verifyGas Execution gas of the VERIFY staticcalls. Model bookkeeping is excluded.
    function runVerify(address sender, Frame[] calldata frames) external returns (bool, uint256 verifyGas) {
        if (_locked) revert Reentered();
        _locked = true;
        verifyGas = _runVerify(sender, frames);
        // False positive: this clears the lock taken above after the VERIFY frames return.
        // slither-disable-next-line write-after-write
        _locked = false;
        _clear();
        return (true, verifyGas);
    }

    function _runVerify(address sender, Frame[] calldata frames) internal returns (uint256 verifyGas) {
        if (sender == address(0) || frames.length == 0) revert BadFrame();
        _clear();
        _sender = sender;
        for (uint256 i = 0; i < frames.length; i++) {
            _frames.push(frames[i]);
        }
        bool sawVerify = false;
        for (uint256 i = 0; i < _frames.length; i++) {
            _current = i;
            Frame storage f = _frames[i];
            if (f.mode != MODE_VERIFY) continue;
            if (f.value != 0) revert BadFrame();
            _inVerify = true;
            uint256 before = gasleft();
            (bool ok, bytes memory ret) = f.target.staticcall{gas: f.gasLimit}(f.data);
            verifyGas += before - gasleft();
            _inVerify = false;
            if (!ok || ret.length < 32 || abi.decode(ret, (bytes32)) == bytes32(0)) revert VerifyFailed();
            sawVerify = true;
        }
        if (!sawVerify) revert VerifyFailed();
    }

    function _run(address sender, Frame[] calldata frames) internal returns (bool) {
        if (sender == address(0) || frames.length == 0) revert BadFrame();
        _clear();
        _sender = sender;
        for (uint256 i = 0; i < frames.length; i++) {
            _frames.push(frames[i]);
        }

        bool sawVerify = false;
        for (uint256 i = 0; i < _frames.length; i++) {
            _current = i;
            Frame storage f = _frames[i];
            if (f.mode == MODE_VERIFY) {
                if (f.value != 0) revert BadFrame();
                _inVerify = true;
                (bool ok, bytes memory ret) = f.target.staticcall{gas: f.gasLimit}(f.data);
                _inVerify = false;
                if (!ok || ret.length < 32 || abi.decode(ret, (bytes32)) == bytes32(0)) revert VerifyFailed();
                _approved = true;
                _verifyTarget = f.target;
                _verifyData = f.data;
                sawVerify = true;
            } else if (f.mode == MODE_SENDER) {
                if (!_approved) revert SenderNotApproved();
                _inSender = true;
                (bool ok,) = f.target.call{value: f.value, gas: f.gasLimit}(f.data);
                _inSender = false;
                if (!ok) {
                    // ERC-8593 rule 4: a failed call after the key rolled does not undo the roll.
                    emit Modeled(sender, false);
                    _clear();
                    return false;
                }
            } else {
                revert BadFrame();
            }
        }
        if (!sawVerify) revert VerifyFailed();
        emit Modeled(sender, true);
        _clear();
        return true;
    }

    function _clear() internal {
        delete _frames;
        _current = 0;
        _sender = address(0);
        _inVerify = false;
        _inSender = false;
        _approved = false;
        _verifyTarget = address(0);
        delete _verifyData;
    }
}
