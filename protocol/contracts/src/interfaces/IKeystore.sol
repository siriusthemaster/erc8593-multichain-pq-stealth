// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title IKeystore
/// @notice Read and write surface of EIP-8571 used by this prototype.
/// @dev The canonical Keystore address is still TBD in the draft. Tests deploy a local reference.
interface IKeystore {
    event SignerAdded(address indexed account, bytes32 indexed id, address indexed authenticator, bytes12 config);
    event SignerRemoved(address indexed account, bytes32 indexed id, address indexed authenticator, bytes12 config);

    function authenticate(address account, bytes32 hash, bytes calldata auth)
        external
        view
        returns (bytes32 id, bytes12 config);
    function authenticateTransaction(address account, bytes calldata auth)
        external
        view
        returns (bytes32 id, bytes12 config);
    function signer(address account, bytes32 id) external view returns (bytes12 config, address authenticator);
    function signerCount(address account) external view returns (uint256 all, uint256 full);
    function addSigner(bytes32 id, bytes12 config, address authenticator) external;
    function removeSigner(bytes32 id) external;
}

/// @title IAuthenticator
/// @notice EIP-8571 authenticator. Returns the key id, or zero when the signature is not accepted.
interface IAuthenticator {
    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32 id);
    function authenticateTransaction(bytes calldata data) external view returns (bytes32 id);
}
