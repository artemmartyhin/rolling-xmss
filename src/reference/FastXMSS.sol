// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title WOTS+ / XMSS verifier, same scheme as WOTSPlus.sol + XMSS.sol, hot loops in Yul
/// @notice Bit-for-bit compatible with the reference libraries (same vectors pass). The only change is
///         how the bytes get hashed: the tweak buffer is laid out in memory once and each chain step
///         rewrites one byte (step) and one word (x) instead of going through abi.encodePacked.
library FastXMSS {
    uint256 internal constant SIG_BYTES = 67 * 32; // 2144

    /// @dev T buffer (76 bytes): pubSeed[0..32) ‖ leaf[32..36) ‖ chain[36..40) ‖ step[40..44) ‖ x[44..76)
    ///      pk buffer (2180 bytes): pubSeed ‖ leaf ‖ pk_0 … pk_66
    function pkFromSig(bytes32 pubSeed, uint32 leaf, bytes32 msgHash, bytes calldata sig)
        internal
        pure
        returns (bytes32 pkHash)
    {
        require(sig.length == SIG_BYTES, "WOTS: sig length");
        assembly ("memory-safe") {
            let t := mload(0x40)
            let buf := add(t, 96)
            let leafWord := shl(224, and(leaf, 0xffffffff))
            mstore(t, pubSeed)
            mstore(add(t, 32), leafWord)
            mstore(buf, pubSeed)
            mstore(add(buf, 32), leafWord)

            let p43 := add(t, 43)
            let p44 := add(t, 44)
            let out := add(buf, 36)
            let src := sig.offset
            let csum := 0
            for { let i := 0 } lt(i, 67) { i := add(i, 1) } {
                let d
                switch lt(i, 64)
                case 1 {
                    d := and(shr(sub(252, shl(2, i)), msgHash), 15)
                    csum := add(csum, sub(15, d))
                }
                default { d := and(shr(shl(2, sub(66, i)), csum), 15) }

                // chain index; also zeroes step bytes 40..42, byte 43 is set per step below
                mstore(add(t, 36), shl(224, i))
                let x := calldataload(src)
                for {} lt(d, 15) { d := add(d, 1) } {
                    mstore8(p43, d)
                    mstore(p44, x)
                    x := keccak256(t, 76)
                }
                mstore(out, x)
                src := add(src, 32)
                out := add(out, 32)
            }
            pkHash := keccak256(buf, 2180)
        }
    }

    /// @notice sig = be32(leaf) ‖ wotsSig ‖ auth[height]. Returns the leaf index and the recomputed root.
    function rootFromSig(bytes32 pubSeed, uint32 height, bytes32 msgHash, bytes calldata sig)
        internal
        pure
        returns (uint32 leaf, bytes32 root)
    {
        require(sig.length == 4 + SIG_BYTES + 32 * uint256(height), "XMSS: sig length");
        leaf = uint32(bytes4(sig[0:4]));
        require(leaf < 1 << height, "XMSS: leaf out of range");
        root = pkFromSig(pubSeed, leaf, msgHash, sig[4:4 + SIG_BYTES]);
        assembly ("memory-safe") {
            // node buffer (104 bytes): pubSeed ‖ be32(height) ‖ be32(index) ‖ left ‖ right
            let t := mload(0x40)
            mstore(t, pubSeed)
            let src := add(sig.offset, 2148)
            let idx := leaf
            for { let i := 1 } iszero(gt(i, height)) { i := add(i, 1) } {
                let b := shl(5, and(idx, 1)) // 0 if we are the left child, 32 if the right
                idx := shr(1, idx)
                mstore(add(t, 32), or(shl(224, i), shl(192, idx)))
                mstore(add(add(t, 40), b), root)
                mstore(add(add(t, 40), xor(b, 32)), calldataload(src))
                root := keccak256(t, 104)
                src := add(src, 32)
            }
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
