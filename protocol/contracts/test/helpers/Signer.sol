// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Fors} from "../../src/libraries/Fors.sol";
import {KeyTree} from "../../src/libraries/KeyTree.sol";
import {WotsPlus} from "../../src/libraries/WotsPlus.sol";

/// @dev Test-only signer. Production signing lives in the TypeScript wallet.
library Signer {
    function wotsPk(bytes32 seed, bytes16 pubSeed) internal pure returns (bytes32) {
        bytes memory tops = new bytes(WotsPlus.SIG_LENGTH);
        bytes memory scratch = _scratch(pubSeed);
        for (uint256 i = 0; i < WotsPlus.LEN; i++) {
            bytes32 x = _wotsSk(seed, i);
            for (uint256 j = 0; j < WotsPlus.W - 1; j++) {
                x = _chain(scratch, i, j, x);
            }
            assembly ("memory-safe") {
                mstore(add(add(tops, 32), mul(i, 32)), x)
            }
        }
        return keccak256(abi.encodePacked(bytes("wots+/pk/v1"), pubSeed, tops));
    }

    function wotsSign(bytes32 seed, bytes16 pubSeed, bytes32 message) internal pure returns (bytes memory sig) {
        sig = new bytes(WotsPlus.SIG_LENGTH);
        uint8[67] memory d = WotsPlus.digits(message);
        bytes memory scratch = _scratch(pubSeed);
        for (uint256 i = 0; i < WotsPlus.LEN; i++) {
            bytes32 x = _wotsSk(seed, i);
            for (uint256 j = 0; j < d[i]; j++) {
                x = _chain(scratch, i, j, x);
            }
            assembly ("memory-safe") {
                mstore(add(add(sig, 32), mul(i, 32)), x)
            }
        }
    }

    function _scratch(bytes16 pubSeed) private pure returns (bytes memory scratch) {
        scratch = new bytes(60);
        bytes memory domain = bytes("wots+/f/v1");
        assembly ("memory-safe") {
            mcopy(add(scratch, 32), add(domain, 32), 10)
            mstore(add(scratch, 42), pubSeed)
        }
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

    function _wotsSk(bytes32 seed, uint256 i) private pure returns (bytes32 out) {
        bytes memory buf = new bytes(51);
        bytes memory domain = bytes("erc8593/wots/sk/v1");
        assembly ("memory-safe") {
            let p := add(buf, 32)
            mcopy(p, add(domain, 32), 18)
            mstore(add(p, 18), seed)
            mstore8(add(p, 50), i)
            out := keccak256(p, 51)
        }
    }

    function treeRoot(bytes32[4] memory leafSeeds, bytes16 pubSeed) internal pure returns (bytes32) {
        bytes32[4] memory leaves;
        for (uint256 i = 0; i < 4; i++) {
            leaves[i] = KeyTree.leafOf(wotsPk(leafSeeds[i], pubSeed));
        }
        bytes32 n0 = KeyTree.node(leaves[0], leaves[1]);
        bytes32 n1 = KeyTree.node(leaves[2], leaves[3]);
        return KeyTree.node(n0, n1);
    }

    function treeSign(bytes32[4] memory leafSeeds, bytes16 pubSeed, uint256 index, bytes32 message)
        internal
        pure
        returns (bytes memory sig)
    {
        bytes32[4] memory leaves;
        for (uint256 i = 0; i < 4; i++) {
            leaves[i] = KeyTree.leafOf(wotsPk(leafSeeds[i], pubSeed));
        }
        bytes memory wots = wotsSign(leafSeeds[index], pubSeed, message);
        bytes32 sib0 = (index & 1 == 0) ? leaves[index + 1] : leaves[index - 1];
        bytes32 n0 = KeyTree.node(leaves[0], leaves[1]);
        bytes32 n1 = KeyTree.node(leaves[2], leaves[3]);
        bytes32 sib1 = index < 2 ? n1 : n0;
        sig = abi.encodePacked(uint8(index), wots, sib0, sib1);
    }

    function forsPk(bytes32 seed) internal pure returns (bytes32) {
        bytes memory roots = new bytes(Fors.K * 32);
        for (uint256 t = 0; t < Fors.K; t++) {
            bytes32 root = _forsRoot(seed, t);
            assembly ("memory-safe") {
                mstore(add(add(roots, 32), mul(t, 32)), root)
            }
        }
        return keccak256(abi.encodePacked(bytes("fors/pk/v1"), roots));
    }

    function forsSign(bytes32 seed, bytes32 message) internal pure returns (bytes memory sig) {
        sig = new bytes(Fors.SIG_LENGTH);
        bytes32 h = keccak256(abi.encodePacked(bytes("fors/msg/v1"), message));
        for (uint256 t = 0; t < Fors.K; t++) {
            _forsSignTree(seed, h, t, sig);
        }
    }

    function _forsSignTree(bytes32 seed, bytes32 h, uint256 t, bytes memory sig) private pure {
        uint256 idx = (uint256(h) >> (t * Fors.A)) & (Fors.TREE_LEAVES - 1);
        uint256 off = t * Fors.PART;
        bytes32[] memory nodes = _forsLeaves(seed, t);
        _write(sig, off, _forsSk(seed, t, idx));
        uint256 path = idx;
        uint256 width = Fors.TREE_LEAVES;
        for (uint256 level = 0; level < Fors.A; level++) {
            _write(sig, off + 32 + level * 32, nodes[path ^ 1]);
            _forsParentLayer(nodes, width);
            // parent layer writes the next level into the front of nodes
            width /= 2;
            path >>= 1;
        }
    }

    function _forsParentLayer(bytes32[] memory nodes, uint256 width) private pure {
        bytes memory buf = new bytes(76);
        bytes memory domain = bytes("fors/node/v1");
        assembly ("memory-safe") {
            mcopy(add(buf, 32), add(domain, 32), 12)
        }
        for (uint256 i = 0; i < width / 2; i++) {
            bytes32 left = nodes[2 * i];
            bytes32 right = nodes[2 * i + 1];
            bytes32 parent;
            assembly ("memory-safe") {
                let p := add(buf, 32)
                mstore(add(p, 12), left)
                mstore(add(p, 44), right)
                parent := keccak256(p, 76)
            }
            nodes[i] = parent;
        }
    }

    function _forsSk(bytes32 seed, uint256 tree, uint256 index) private pure returns (bytes32 out) {
        bytes memory buf = new bytes(45);
        bytes memory domain = bytes("fors/sk/v1");
        assembly ("memory-safe") {
            let p := add(buf, 32)
            mcopy(p, add(domain, 32), 10)
            mstore(add(p, 10), seed)
            mstore8(add(p, 42), tree)
            mstore8(add(p, 43), shr(8, index))
            mstore8(add(p, 44), index)
            out := keccak256(p, 45)
        }
    }

    function _forsLeaf(bytes32 seed, uint256 tree, uint256 index) private pure returns (bytes32 out) {
        bytes32 sk = _forsSk(seed, tree, index);
        bytes memory buf = new bytes(44);
        bytes memory domain = bytes("fors/leaf/v1");
        assembly ("memory-safe") {
            let p := add(buf, 32)
            mcopy(p, add(domain, 32), 12)
            mstore(add(p, 12), sk)
            out := keccak256(p, 44)
        }
    }

    function _forsLeaves(bytes32 seed, uint256 tree) private pure returns (bytes32[] memory nodes) {
        nodes = new bytes32[](Fors.TREE_LEAVES);
        bytes memory skBuf = new bytes(45);
        bytes memory leafBuf = new bytes(44);
        bytes memory skDomain = bytes("fors/sk/v1");
        bytes memory leafDomain = bytes("fors/leaf/v1");
        assembly ("memory-safe") {
            mcopy(add(skBuf, 32), add(skDomain, 32), 10)
            mstore(add(skBuf, 42), seed)
            mstore8(add(skBuf, 74), tree)
            mcopy(add(leafBuf, 32), add(leafDomain, 32), 12)
        }
        for (uint256 i = 0; i < Fors.TREE_LEAVES; i++) {
            bytes32 leaf;
            assembly ("memory-safe") {
                let sp := add(skBuf, 32)
                mstore8(add(sp, 43), shr(8, i))
                mstore8(add(sp, 44), i)
                let sk := keccak256(sp, 45)
                let lp := add(leafBuf, 32)
                mstore(add(lp, 12), sk)
                leaf := keccak256(lp, 44)
            }
            nodes[i] = leaf;
        }
    }

    function _forsParent(bytes32 left, bytes32 right) private pure returns (bytes32 out) {
        bytes memory buf = new bytes(76);
        bytes memory domain = bytes("fors/node/v1");
        assembly ("memory-safe") {
            let p := add(buf, 32)
            mcopy(p, add(domain, 32), 12)
            mstore(add(p, 12), left)
            mstore(add(p, 44), right)
            out := keccak256(p, 76)
        }
    }

    function _forsRoot(bytes32 seed, uint256 tree) private pure returns (bytes32) {
        bytes32[] memory nodes = _forsLeaves(seed, tree);
        uint256 width = Fors.TREE_LEAVES;
        while (width > 1) {
            _forsParentLayer(nodes, width);
            width /= 2;
        }
        return nodes[0];
    }

    function _write(bytes memory buf, uint256 off, bytes32 word) private pure {
        assembly ("memory-safe") {
            mstore(add(add(buf, 32), off), word)
        }
    }
}
