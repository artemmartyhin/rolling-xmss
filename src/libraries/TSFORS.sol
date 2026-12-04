// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {
    TS_A_SHIFT,
    TS_B_SHIFT,
    TS_C_SHIFT,
    TS_FORS_A,
    TS_FORS_IDX_SHIFT,
    TS_FORS_K,
    TS_FORS_MSG_LEN,
    TS_FORS_ROOTS_LEN,
    TS_FORS_SIG,
    TS_MSG_OFF,
    TS_N,
    TS_NODE_IN,
    TS_NODE_R,
    TS_N_SHIFT,
    TS_RHO_LEN,
    TS_SEED_SHIFT,
    TS_CHAIN_IN,
    TS_TYPE_FORS_LEAF,
    TS_TYPE_FORS_MSG,
    TS_TYPE_FORS_NODE,
    TS_TYPE_FORS_ROOTS
} from "./TSParams.sol";

/// @title TSFORS
/// @notice Verifier for the recovery key: FORS, the few-time signature inside SLH-DSA, on the same
///         tweakable hash as TSXMSS.
/// @dev Reference implementation and byte-level spec: signer/src/fors.rs and docs/SPEC.md.
///
///      FORS needs no signer state: the message decides which secret values a signature reveals, one
///      leaf in each of K trees of 2^A leaves. That is what makes it fit for recovery, the one moment
///      when the state of the one-time keys may be lost. A forgery needs a message all of whose K
///      indices fall on leaves that earlier signatures revealed, so the key weakens gradually with the
///      number of DIFFERENT messages signed instead of breaking at the second one.
///
///      tweak   = pubSeed | type(1) | a(be32) | b(be32) | c(1) | 0...                (as in TSXMSS, types 4..7)
///      leaf      type 4, a = tree, b = leaf index               H_N(tweak | secret value)
///      node      type 5, a = tree, b = node index, c = height   H_N(tweak | left | right), height 1..A
///      key       type 6                                          PK = H_N(tweak | root_0 | ... | root_{K-1})
///      message   type 7                                          D = keccak256(tweak | R | msgHash)
///      index of tree i = bits [i * A, (i + 1) * A) of D, from the top
///      signature = R | for each tree: secret value | auth[A]
library TSFORS {
    /// @dev Length of a signature in bytes.
    uint256 internal constant SIG_LEN = TS_FORS_SIG;

    /// @notice Verify a FORS signature.
    /// @dev Returns false instead of reverting on any malformed input, including a wrong length.
    /// @param pubSeed Public seed, left-aligned; the first SEED_LEN bytes are used.
    /// @param key The recovery key, left-aligned; the first N bytes are compared.
    /// @param msgHash The 32-byte message that was signed.
    /// @param sig Signature bytes, SIG_LEN long.
    /// @return ok True if `sig` is a valid signature of `msgHash` under (`pubSeed`, `key`).
    function verify(bytes32 pubSeed, bytes32 key, bytes32 msgHash, bytes calldata sig) internal pure returns (bool ok) {
        assembly ("memory-safe") {
            // Values live in the high N bytes of a word and are never masked: every keccak256 length is
            // chosen so that the low parts are not hashed.
            // Memory: m = tweak word and m+32 = payload of the hash being computed, m+128 = tweak of the
            // key hash, m+160 = the K roots.

            /// Root of one tree: hash the revealed secret value into its leaf, then climb A levels.
            function treeRoot(m, tw, idx, src) -> node {
                let pL := add(m, 32)
                let pR := add(m, TS_NODE_R)
                mstore(m, or(xor(tw, xor(TS_TYPE_FORS_NODE, TS_TYPE_FORS_LEAF)), shl(TS_B_SHIFT, idx)))
                mstore(pL, calldataload(src))
                node := keccak256(m, TS_CHAIN_IN)
                for { let j := 1 } iszero(gt(j, TS_FORS_A)) { j := add(j, 1) } {
                    src := add(src, TS_N)
                    let right := and(idx, 1)
                    idx := shr(1, idx)
                    mstore(m, or(tw, or(shl(TS_B_SHIFT, idx), shl(TS_C_SHIFT, j))))
                    switch right
                    case 0 {
                        mstore(pL, node)
                        mstore(pR, calldataload(src))
                    }
                    default {
                        mstore(pL, calldataload(src))
                        mstore(pR, node)
                    }
                    node := keccak256(m, TS_NODE_IN)
                }
            }

            if eq(sig.length, TS_FORS_SIG) {
                let m := mload(0x40)
                let seed := shl(TS_SEED_SHIFT, shr(TS_SEED_SHIFT, pubSeed))

                // message digest: keccak256(tweak7 | R | msgHash)
                mstore(m, or(seed, TS_TYPE_FORS_MSG))
                mstore(add(m, 32), calldataload(sig.offset))
                mstore(add(m, TS_MSG_OFF), msgHash)
                let dg := keccak256(m, TS_FORS_MSG_LEN)

                let out := add(m, 160)
                let src := add(sig.offset, TS_RHO_LEN)
                let step := mul(TS_N, add(TS_FORS_A, 1)) // bytes one tree takes in the signature
                for { let i := 0 } lt(i, TS_FORS_K) { i := add(i, 1) } {
                    // tw: node tweak of tree i, without index and height
                    let tw := or(seed, or(TS_TYPE_FORS_NODE, shl(TS_A_SHIFT, i)))
                    mstore(out, treeRoot(m, tw, shr(TS_FORS_IDX_SHIFT, dg), src))
                    dg := shl(TS_FORS_A, dg)
                    out := add(out, TS_N)
                    src := add(src, step)
                }

                mstore(add(m, 128), or(seed, TS_TYPE_FORS_ROOTS))
                ok := eq(shr(TS_N_SHIFT, keccak256(add(m, 128), TS_FORS_ROOTS_LEN)), shr(TS_N_SHIFT, key))
            }
        }
    }
}
