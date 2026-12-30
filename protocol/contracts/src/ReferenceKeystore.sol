// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title ReferenceKeystore
/// @notice Local EIP-8571 rows: id | config | authenticator. Only the account writes its rows.
/// @dev Test double. The draft leaves the canonical address TBD.
contract ReferenceKeystore {
    event SignerAdded(address indexed account, bytes32 indexed id, address indexed authenticator, bytes12 config);
    event SignerRemoved(address indexed account, bytes32 indexed id, address indexed authenticator, bytes12 config);

    struct Row {
        address authenticator;
        bytes12 config;
    }

    struct Count {
        uint128 all;
        uint128 full;
    }

    error InvalidKey(address authenticator, bytes32 id);
    error DuplicateSigner(bytes32 id);
    error UnknownSigner(bytes32 id);
    error NoFullKey();

    mapping(bytes32 id => mapping(address account => Row)) private _rows;
    mapping(address account => Count) private _counts;

    function authenticate(address account, bytes32 hash, bytes calldata auth)
        external
        view
        returns (bytes32 id, bytes12 config)
    {
        if (hash == bytes32(0) || auth.length < 20) return (0, 0);
        address authenticator = address(bytes20(auth[0:20]));
        (bool ok, bytes memory ret) =
            authenticator.staticcall(abi.encodeWithSignature("authenticate(bytes32,bytes)", hash, auth[20:]));
        if (!ok || ret.length != 32) return (0, 0);
        id = abi.decode(ret, (bytes32));
        if (id == 0) return (0, 0);
        Row storage row = _rows[id][account];
        if (row.authenticator == address(0) || row.authenticator != authenticator) return (0, 0);
        return (id, row.config);
    }

    function authenticateTransaction(address account, bytes calldata auth)
        external
        view
        returns (bytes32 id, bytes12 config)
    {
        if (auth.length < 20) return (0, 0);
        address authenticator = address(bytes20(auth[0:20]));
        (bool ok, bytes memory ret) =
            authenticator.staticcall(abi.encodeWithSignature("authenticateTransaction(bytes)", auth[20:]));
        if (!ok || ret.length != 32) return (0, 0);
        id = abi.decode(ret, (bytes32));
        if (id == 0) return (0, 0);
        Row storage row = _rows[id][account];
        if (row.authenticator == address(0) || row.authenticator != authenticator) return (0, 0);
        return (id, row.config);
    }

    function signer(address account, bytes32 id) external view returns (bytes12 config, address authenticator) {
        Row storage row = _rows[id][account];
        return (row.config, row.authenticator);
    }

    function signerCount(address account) external view returns (uint256 all, uint256 full) {
        Count storage count = _counts[account];
        return (count.all, count.full);
    }

    function addSigner(bytes32 id, bytes12 config, address authenticator) external {
        if (id == 0 || authenticator == address(0)) revert InvalidKey(authenticator, id);
        Row storage row = _rows[id][msg.sender];
        if (row.authenticator != address(0)) revert DuplicateSigner(id);
        Count storage count = _counts[msg.sender];
        if (config == 0) {
            ++count.full;
        } else if (count.full == 0) {
            revert NoFullKey();
        }
        ++count.all;
        row.authenticator = authenticator;
        row.config = config;
        emit SignerAdded(msg.sender, id, authenticator, config);
    }

    function removeSigner(bytes32 id) external {
        Row storage row = _rows[id][msg.sender];
        if (row.authenticator == address(0)) revert UnknownSigner(id);
        Count storage count = _counts[msg.sender];
        if (row.config == 0) {
            if (count.full <= 1) revert NoFullKey();
            --count.full;
        }
        --count.all;
        address authenticator = row.authenticator;
        bytes12 config = row.config;
        delete _rows[id][msg.sender];
        emit SignerRemoved(msg.sender, id, authenticator, config);
    }
}
