// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IRollingKeyAccount
/// @notice What a wallet needs from an account whose signing key is used up by signing: which key is in
///         force, how to sign for it, how many different messages it may sign, and how to replace it when
///         the signer's own record of used keys is lost. Draft, see docs/ERC-DRAFT.md.
/// @dev Scheme-neutral on purpose. The key is an opaque 32-byte commitment: a Merkle root, the hash of a
///      one-time public key, or anything else the scheme named by `keyScheme` defines.
interface IRollingKeyAccount {
    /// @notice The recovery key replaced the key in force without a signature of that key.
    /// @param sequence Sequence number that was skipped.
    /// @param newKey Key commitment now in force, for sequence number `sequence + 1`.
    event Recovered(uint64 indexed sequence, bytes32 newKey);

    /// @notice The key in force and the number of the next action.
    /// @return key Commitment to the key that must sign action number `sequence`.
    /// @return sequence Actions accepted so far, recoveries included. A signature is valid for one value only.
    function keyState() external view returns (bytes32 key, uint64 sequence);

    /// @notice Identifier of the signature scheme and its parameter set, the hash of a published name.
    function keyScheme() external view returns (bytes32 schemeId);

    /// @notice How many different messages the key in force may sign before any of them lands.
    /// @dev 1 for a single one-time key. Signing the same message again does not count.
    function signaturesPerKey() external view returns (uint256 count);

    /// @notice The key that can replace the key in force. Its scheme must not need signer state.
    function recoveryKey() external view returns (bytes32 key);

    /// @notice Identifier of the recovery key's scheme and parameter set.
    function recoveryScheme() external view returns (bytes32 schemeId);

    /// @notice How many recoveries the recovery key supports at its full security level.
    function recoveryBudget() external view returns (uint256 count);

    /// @notice Digest the recovery key signs to install `newKey`.
    function recoverDigest(bytes32 newKey) external view returns (bytes32);

    /// @notice Install `newKey` for sequence number `sequence + 1`, authorised by the recovery key.
    function recover(bytes32 newKey, bytes calldata signature) external;
}
