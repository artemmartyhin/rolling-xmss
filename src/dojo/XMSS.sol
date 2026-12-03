// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {WOTSPlus} from "./WOTSPlus.sol";

/// @title XMSS verifier (Day 2–3 exercise)
/// @notice Many-time signature: a Merkle tree whose leaves are WOTS+ compressed public keys (one per leaf index).
///         Signature bytes: be32(leaf) ‖ wotsSig (67 × 32) ‖ authPath (height × 32).
///         Node(height, index) = keccak256(pubSeed ‖ be32(height) ‖ be32(index) ‖ left ‖ right), height of the PARENT (1..h).
library XMSS {
    /// @dev Merkle parent hash.
    function node(bytes32 pubSeed, uint32 height, uint32 index, bytes32 left, bytes32 right)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encodePacked(pubSeed, height, index, left, right));
    }

    /// @notice Recompute the tree root from an XMSS signature. Caller compares with the stored root.
    /// @param height tree height h (2^h one-time keys)
    /// @param sig be32(leaf) ‖ wotsSig ‖ auth[h]
    /// @return leaf the one-time key index used (caller MUST record it to prevent reuse)
    /// @return root the recomputed root
    function rootFromSig(bytes32 pubSeed, uint32 height, bytes32 msgHash, bytes calldata sig)
        internal
        pure
        returns (uint32 leaf, bytes32 root)
    {
        require(sig.length == 4 + WOTSPlus.SIG_BYTES + 32 * uint256(height), "XMSS: sig length");
        leaf = uint32(bytes4(sig[0:4]));
        require(leaf < 1 << height, "XMSS: leaf out of range");
        root = WOTSPlus.pkFromSig(pubSeed, leaf, msgHash, sig[4:4 + WOTSPlus.SIG_BYTES]);
        uint32 idx = leaf;
        for (uint32 i = 0; i < height; i++) {
            uint256 off = 4 + WOTSPlus.SIG_BYTES + 32 * i;
            bytes32 s = bytes32(sig[off:off + 32]);
            if (idx & 1 == 0) {
                root = node(pubSeed, uint32(i + 1), idx >> 1, root, s);
            } else {
                root = node(pubSeed, uint32(i + 1), idx >> 1, s, root);
            }
            idx = idx >> 1;
        }
    }

    function verify(bytes32 pubSeed, uint32 height, bytes32 root, bytes32 msgHash, bytes calldata sig)
        internal
        pure
        returns (bool ok, uint32 leaf)
    {
        bytes32 r;
        (leaf, r) = rootFromSig(pubSeed, height, msgHash, sig);
        ok = r == root;
    }
}
