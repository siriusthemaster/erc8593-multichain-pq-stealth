// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Fors} from "../src/libraries/Fors.sol";
import {KeyTree} from "../src/libraries/KeyTree.sol";
import {WotsPlus} from "../src/libraries/WotsPlus.sol";
import {Signer} from "./helpers/Signer.sol";

/// @dev Checks the JSON vectors written by protocol/scripts/write-vectors.ts.
contract VectorTest is Test {
    function test_jsonVectorsMatchSolidity() public view {
        string memory json = vm.readFile("test/vectors/erc8593.json");
        bytes32 master = vm.parseJsonBytes32(json, ".master");
        bytes32 recoveryMaster = vm.parseJsonBytes32(json, ".recoveryMaster");
        uint256 chainId = vm.parseUint(vm.parseJsonString(json, ".chainId"));
        bytes32 firstRoot = vm.parseJsonBytes32(json, ".firstRoot");
        bytes32 treeMessage = vm.parseJsonBytes32(json, ".treeMessage");
        bytes memory treeSignature = vm.parseJsonBytes(json, ".treeSignature");
        bytes32 forsPk = vm.parseJsonBytes32(json, ".forsPk");
        bytes32 forsMessage = vm.parseJsonBytes32(json, ".forsMessage");
        bytes memory forsSignature = vm.parseJsonBytes(json, ".forsSignature");

        bytes32[4] memory seeds;
        for (uint256 i = 0; i < 4; i++) {
            seeds[i] = keccak256(abi.encodePacked(bytes("erc8593/first/v1"), master, chainId, uint8(i)));
        }
        bytes16 seed = WotsPlus.pubSeed(chainId, address(0));
        assertEq(Signer.treeRoot(seeds, seed), firstRoot);
        assertEq(treeSignature.length, 2209);
        assertEq(KeyTree.recoverRoot(treeMessage, seed, treeSignature), firstRoot);
        assertEq(Signer.treeSign(seeds, seed, 0, treeMessage), treeSignature);

        bytes32 rseed = keccak256(abi.encodePacked(bytes("erc8593/recovery/v1"), recoveryMaster));
        assertEq(Signer.forsPk(rseed), forsPk);
        assertEq(forsSignature.length, Fors.SIG_LENGTH);
        assertTrue(Fors.verify(forsMessage, forsPk, forsSignature));
        assertEq(Signer.forsSign(rseed, forsMessage), forsSignature);
    }
}
