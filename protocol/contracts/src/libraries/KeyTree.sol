// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {WotsPlus} from "./WotsPlus.sol";

/// @title KeyTree
/// @notice Merkle tree of SIGNATURES_PER_KEY WOTS+ public keys. Height 2, four leaves.
/// @dev Signature: leafIndex (1) || wots signature (2144) || auth path (64). Total 2209 bytes.
///      The 2209-byte length is 1 + 67*32 + 2*32. rolling-xmss publishes a 572-byte signature
///      for a different scheme: 16-byte hash values, 32 target-sum chains, and a randomizer.
library KeyTree {
    uint256 internal constant HEIGHT = 2;
    uint256 internal constant LEAVES = 4;
    uint256 internal constant SIG_LENGTH = 1 + WotsPlus.SIG_LENGTH + HEIGHT * 32;

    function leafOf(bytes32 wotsPk) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes("erc8593/leaf/v1"), wotsPk));
    }

    function node(bytes32 left, bytes32 right) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes("erc8593/node/v1"), left, right));
    }

    function recoverRoot(bytes32 message, bytes16 pubSeed, bytes memory sig) internal pure returns (bytes32) {
        if (sig.length != SIG_LENGTH) return bytes32(0);
        uint256 index = uint8(sig[0]);
        if (index >= LEAVES) return bytes32(0);
        bytes32 pk = WotsPlus.recoverPkAt(message, pubSeed, sig, 1);
        if (pk == bytes32(0)) return bytes32(0);
        bytes32 acc = leafOf(pk);
        uint256 path = index;
        for (uint256 level = 0; level < HEIGHT; level++) {
            uint256 off = 1 + WotsPlus.SIG_LENGTH + level * 32;
            bytes32 sib;
            assembly ("memory-safe") {
                sib := mload(add(add(sig, 32), off))
            }
            acc = (path & 1 == 0) ? node(acc, sib) : node(sib, acc);
            path >>= 1;
        }
        return acc;
    }
}
