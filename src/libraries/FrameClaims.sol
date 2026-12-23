// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {TS_N_SHIFT, TS_SEED_SHIFT} from "./TSParams.sol";

/// @title FrameClaims
/// @notice What the account and its proof verifiers must agree on for EIP-8141 frame transactions: the
///         `key` of a claim and the digest a signature is made over.
/// @dev A proof frame proves a claim (verifier, key, msg). The verifier runs in the pure context: it sees
///      its calldata and nothing else, so everything that decides which signatures count has to be in the
///      32-byte key. The key is a hash of the public values, and the proof carries those values in front of
///      the signature. The account derives the same key from its storage and asks whether the transaction
///      proves it.
library FrameClaims {
    /// @dev Domain tags: a frame signature is never an `execute`, `recover` or user operation signature.
    bytes32 internal constant FRAME_TAG = keccak256("RollingAccountFrames.frame");
    bytes32 internal constant FRAME_RECOVER_TAG = keccak256("RollingAccountFrames.recover");

    /// @notice Key of the claim "a one-time key of this tree signed".
    /// @param seed Public seed of the epoch, left-aligned.
    /// @param root Root of the tree, left-aligned.
    /// @param height Height of the tree.
    /// @param tree Number of the tree inside its epoch: its leaves are [tree << height, (tree + 1) << height).
    /// @return The 32-byte claim key.
    function hotKey(bytes32 seed, bytes32 root, uint256 height, uint256 tree) internal pure returns (bytes32) {
        return keccak256(abi.encode(_top(seed, TS_SEED_SHIFT), _top(root, TS_N_SHIFT), height, tree));
    }

    /// @notice Key of the claim "the recovery key signed".
    /// @param seed Public seed of the account, left-aligned.
    /// @param recKey FORS recovery key, left-aligned.
    /// @return The 32-byte claim key.
    function recoveryKey(bytes32 seed, bytes32 recKey) internal pure returns (bytes32) {
        return keccak256(abi.encode(_top(seed, TS_SEED_SHIFT), _top(recKey, TS_N_SHIFT)));
    }

    /// @notice Digest the hot signer signs for a frame transaction.
    /// @param sigHash Signature hash of the transaction as the protocol computes it.
    /// @return The 32-byte message to sign.
    function frameDigest(bytes32 sigHash) internal pure returns (bytes32) {
        return keccak256(abi.encode(FRAME_TAG, sigHash));
    }

    /// @notice Digest the recovery key signs for a recovery by frame transaction.
    /// @param sigHash Signature hash of the transaction as the protocol computes it.
    /// @return The 32-byte message to sign.
    function frameRecoverDigest(bytes32 sigHash) internal pure returns (bytes32) {
        return keccak256(abi.encode(FRAME_RECOVER_TAG, sigHash));
    }

    /// @dev Keep the high bytes of a left-aligned value and zero the rest, so a value has one encoding.
    function _top(bytes32 word, uint256 shift) private pure returns (bytes32) {
        return (word >> shift) << shift;
    }
}
