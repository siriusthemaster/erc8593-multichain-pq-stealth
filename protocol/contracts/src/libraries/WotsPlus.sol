// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title WotsPlus
/// @notice Winternitz one-time signatures, w = 16, n = 32, Keccak-256, RFC 8391 lengths.
/// @dev Chain step: F(x, i, j) = keccak256("wots+/f/v1" || pubSeed || uint8(i) || uint8(j) || x)
///      Public key: keccak256("wots+/pk/v1" || pubSeed || tops[0] || ... || tops[66])
///      A WOTS+ leaf MUST sign at most one message. The wallet enforces that. The account
///      checks that the tree signature recovers to the key in force. It cannot see leaf reuse.
///
///      Signature length is 67 * 32 = 2144 bytes because each of the 64 message digits and the
///      3 checksum digits is a full 32-byte Keccak-256 value. rolling-xmss l1 uses 16-byte
///      truncated target-sum chains and a 572-byte tree signature. This verifier keeps the
///      32-byte WOTS+ layout.
library WotsPlus {
    uint256 internal constant W = 16;
    uint256 internal constant LEN = 67;
    uint256 internal constant SIG_LENGTH = 67 * 32;

    function digits(bytes32 hash) internal pure returns (uint8[67] memory d) {
        uint256 csum = 0;
        for (uint256 i = 0; i < 32; i++) {
            uint8 b = uint8(hash[i]);
            d[2 * i] = b >> 4;
            d[2 * i + 1] = b & 0x0f;
            csum += 15 - uint256(b >> 4) + 15 - uint256(b & 0x0f);
        }
        csum <<= 4;
        d[64] = uint8((csum >> 12) & 0x0f);
        d[65] = uint8((csum >> 8) & 0x0f);
        d[66] = uint8((csum >> 4) & 0x0f);
    }

    function recoverPk(bytes32 hash, bytes16 seed, bytes memory sig) internal pure returns (bytes32) {
        if (sig.length != SIG_LENGTH) return bytes32(0);
        return recoverPkAt(hash, seed, sig, 0);
    }

    /// @dev Recover from `sig[offset .. offset+SIG_LENGTH)` without copying the WOTS+ bytes.
    function recoverPkAt(bytes32 hash, bytes16 seed, bytes memory sig, uint256 offset)
        internal
        pure
        returns (bytes32)
    {
        if (sig.length < offset + SIG_LENGTH) return bytes32(0);
        uint8[67] memory d = digits(hash);
        bytes memory tops = new bytes(SIG_LENGTH);
        bytes memory scratch = new bytes(60);
        bytes memory domain = bytes("wots+/f/v1");
        assembly ("memory-safe") {
            mcopy(add(scratch, 32), add(domain, 32), 10)
            mstore(add(scratch, 42), seed)
        }
        for (uint256 i = 0; i < LEN; i++) {
            bytes32 x;
            uint256 src = offset + i * 32;
            assembly ("memory-safe") {
                x := mload(add(add(sig, 32), src))
            }
            for (uint256 j = d[i]; j < W - 1; j++) {
                x = _chain(scratch, i, j, x);
            }
            assembly ("memory-safe") {
                mstore(add(add(tops, 32), mul(i, 32)), x)
            }
        }
        return keccak256(abi.encodePacked(bytes("wots+/pk/v1"), seed, tops));
    }

    function pubSeed(uint256 chainId, address account) internal pure returns (bytes16) {
        return bytes16(keccak256(abi.encodePacked(bytes("erc8593/pubseed/v1"), chainId, account)));
    }

    function _chain(bytes memory scratch, uint256 i, uint256 j, bytes32 x) private pure returns (bytes32 out) {
        assembly ("memory-safe") {
            let p := add(scratch, 32)
            mstore8(add(p, 26), i)
            mstore8(add(p, 27), j)
            mstore(add(p, 28), x)
            out := keccak256(p, 60)
        }
    }
}
