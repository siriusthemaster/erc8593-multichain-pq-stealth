// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {RollingAccount} from "./RollingAccount.sol";
import {DirectStorageAccount} from "./DirectStorageAccount.sol";

/// @title AccountFactory
/// @notice CREATE2 factory. The salt does not include the chain id, so funds sent to the address
///         on another chain stay reachable. An address made for another chain is deployed and
///         recovered in one call.
contract AccountFactory {
    address public immutable keystore;
    address public immutable authenticator;
    address public immutable frameModel;

    event AccountCreated(address indexed account, bytes32 firstKey, bytes32 recoveryKey, bool foreignFirstKey);
    event DeployedAndRecovered(address indexed account, bytes32 newKey);

    error CreateFailed();
    error BadSignature();

    constructor(address keystore_, address authenticator_, address frameModel_) {
        keystore = keystore_;
        authenticator = authenticator_;
        frameModel = frameModel_;
    }

    function predict(bytes32 firstKey, bytes32 recoveryKey, bool) public view returns (address) {
        bytes memory code = _initCode(firstKey, recoveryKey, false);
        bytes32 salt = keccak256(abi.encode(firstKey, recoveryKey));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, keccak256(code))))));
    }

    function createAccount(bytes32 firstKey, bytes32 recoveryKey) external returns (address account) {
        return _create(firstKey, recoveryKey, false);
    }

    /// @notice Deploy the account at the foreign-chain address if needed, then recover to `newKey`.
    /// @dev The first key of the original chain must not sign here. Recovery installs a key derived
    ///      for this chain and this address. Anyone may send the call; the recovery signature binds it.
    function deployAndRecover(bytes32 firstKey, bytes32 recoveryKey, bytes32 newKey, bytes calldata signature)
        external
        returns (address account)
    {
        // Same CREATE2 inputs as the original chain, so the address matches and stranded funds stay reachable.
        account = predict(firstKey, recoveryKey, false);
        if (account.code.length == 0) {
            _create(firstKey, recoveryKey, false);
        }
        RollingAccount(payable(account)).recover(newKey, signature);
        emit DeployedAndRecovered(account, newKey);
    }

    function predictDirect(bytes32 firstKey, bytes32 recoveryKey) public view returns (address) {
        bytes memory code = abi.encodePacked(
            type(DirectStorageAccount).creationCode, abi.encode(address(this), firstKey, recoveryKey)
        );
        bytes32 salt = keccak256(abi.encode(firstKey, recoveryKey, false, uint256(1)));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, keccak256(code))))));
    }

    function createDirect(bytes32 firstKey, bytes32 recoveryKey) external returns (address account) {
        bytes memory code = abi.encodePacked(
            type(DirectStorageAccount).creationCode, abi.encode(address(this), firstKey, recoveryKey)
        );
        bytes32 salt = keccak256(abi.encode(firstKey, recoveryKey, false, uint256(1)));
        account = address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, keccak256(code))))));
        if (account.code.length != 0) return account;
        address created;
        assembly ("memory-safe") {
            created := create2(0, add(code, 32), mload(code), salt)
        }
        if (created != account) revert CreateFailed();
        DirectStorageAccount(payable(account)).initialize();
    }

    function _create(bytes32 firstKey, bytes32 recoveryKey, bool foreignFirstKey) internal returns (address account) {
        bytes memory code = _initCode(firstKey, recoveryKey, foreignFirstKey);
        bytes32 salt = keccak256(abi.encode(firstKey, recoveryKey));
        account = address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, keccak256(code))))));
        if (account.code.length != 0) return account;
        address created;
        assembly ("memory-safe") {
            created := create2(0, add(code, 32), mload(code), salt)
        }
        if (created != account) revert CreateFailed();
        RollingAccount(payable(account)).initialize();
        emit AccountCreated(account, firstKey, recoveryKey, foreignFirstKey);
    }

    function _initCode(bytes32 firstKey, bytes32 recoveryKey, bool foreignFirstKey) internal view returns (bytes memory) {
        return abi.encodePacked(
            type(RollingAccount).creationCode,
            abi.encode(
                keystore, authenticator, frameModel, address(this), firstKey, recoveryKey, foreignFirstKey
            )
        );
    }
}
