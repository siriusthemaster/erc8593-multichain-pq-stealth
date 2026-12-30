// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title IRollingKeyAccount
/// @notice ERC-8593 interface used by this prototype.
interface IRollingKeyAccount {
    event Recovered(uint64 indexed sequence, bytes32 newKey);

    function keyState() external view returns (bytes32 key, uint64 sequence);
    function keyScheme() external view returns (bytes32 schemeId);
    function signaturesPerKey() external view returns (uint256 count);

    function recoveryKey() external view returns (bytes32 key);
    function recoveryScheme() external view returns (bytes32 schemeId);
    function recoveryBudget() external view returns (uint256 count);
    function recoverDigest(bytes32 newKey) external view returns (bytes32);
    function recover(bytes32 newKey, bytes calldata signature) external;
}
