// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title StealthAnnouncer
/// @notice Local announcement log for stealth payments. Scanning reads these events.
contract StealthAnnouncer {
    event Announced(
        uint8 indexed schemeId,
        address indexed stealthAddress,
        address indexed caller,
        bytes senderPubKey,
        bytes kemCiphertext,
        uint8 viewTag
    );

    function announce(
        uint8 schemeId,
        address stealthAddress,
        bytes calldata senderPubKey,
        bytes calldata kemCiphertext,
        uint8 viewTag
    ) external {
        emit Announced(schemeId, stealthAddress, msg.sender, senderPubKey, kemCiphertext, viewTag);
    }
}
