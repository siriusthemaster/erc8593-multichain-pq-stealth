// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title Fors
/// @notice Few-time FORS recovery verifier. K = 16 trees, A = 12 (4096 leaves), n = 32, Keccak-256.
/// @dev Stateless: the revealed leaves are a function of the message and the secret seed.
///      Signature layout, repeated K times: secret (32) || auth path (A * 32).
///      Secret derivation binds the leaf index as uint16, because A = 12 does not fit in uint8.
///
///      Coverage bound used for the budget, with the hash modelled as random:
///      (1 - (1 - 2^-A)^q)^K. At q = 16 this is 2^-128.04 classical bits. The same exponent
///      halved is the Grover reading, 64.02 bits. q = 17 falls to 126.65 classical bits.
///      recoveryBudget is 16, the last recovery count that stays at or above 128 classical bits
///      under that formula. This is the coverage formula used by rolling-xmss for the same K and A.
///      It is not a reviewed proof of this 32-byte instantiation.
library Fors {
    uint256 internal constant K = 16;
    uint256 internal constant A = 12;
    uint256 internal constant TREE_LEAVES = 4096;
    uint256 internal constant PART = 32 + A * 32;
    uint256 internal constant SIG_LENGTH = K * PART;

    function verify(bytes32 message, bytes32 pk, bytes memory sig) internal pure returns (bool) {
        if (sig.length != SIG_LENGTH || pk == bytes32(0)) return false;
        bytes32 h = keccak256(abi.encodePacked(bytes("fors/msg/v1"), message));
        bytes memory roots = new bytes(K * 32);
        for (uint256 t = 0; t < K; t++) {
            uint256 idx = (uint256(h) >> (t * A)) & (TREE_LEAVES - 1);
            uint256 off = t * PART;
            bytes32 secret;
            assembly ("memory-safe") {
                secret := mload(add(add(sig, 32), off))
            }
            bytes32 node = keccak256(abi.encodePacked(bytes("fors/leaf/v1"), secret));
            uint256 path = idx;
            for (uint256 level = 0; level < A; level++) {
                bytes32 sib;
                uint256 sibOff = off + 32 + level * 32;
                assembly ("memory-safe") {
                    sib := mload(add(add(sig, 32), sibOff))
                }
                if (path & 1 == 0) {
                    node = keccak256(abi.encodePacked(bytes("fors/node/v1"), node, sib));
                } else {
                    node = keccak256(abi.encodePacked(bytes("fors/node/v1"), sib, node));
                }
                path >>= 1;
            }
            assembly ("memory-safe") {
                mstore(add(add(roots, 32), mul(t, 32)), node)
            }
        }
        return keccak256(abi.encodePacked(bytes("fors/pk/v1"), roots)) == pk;
    }
}
