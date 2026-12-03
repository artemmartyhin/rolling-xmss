// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title WOTS+ one-time post-quantum signature verifier (keccak256 only)
/// @notice Winternitz one-time signature (w = 16). The message digest is split into 64 hex digits,
///         each digit d_i is signed by revealing the i-th hash chain at step d_i; the verifier walks
///         the remaining 15 - d_i steps and compares the chain ends with the public key. Three extra
///         chains sign the checksum sum(15 - d_i), so no digit can be forged upwards.
///         Security rests on preimage resistance of keccak256 alone, nothing here is touched by Shor.
library WOTSPlus {
    uint256 internal constant W = 16; // chain length: digits 0..15
    uint256 internal constant LEN1 = 64; // message digits (256 bits / 4)
    uint256 internal constant LEN2 = 3; // checksum digits (max sum = 64 * 15 = 960 < 16^3)
    uint256 internal constant LEN = LEN1 + LEN2; // 67 chains
    uint256 internal constant SIG_BYTES = LEN * 32; // 2144

    /// @dev Tweakable hash: keccak256(pubSeed || leaf || chain || step || x).
    ///      The tweak makes every chain step unique across keys, leaves and chains.
    function T(bytes32 pubSeed, uint32 leaf, uint32 chainIdx, uint32 step, bytes32 x) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(pubSeed, leaf, chainIdx, step, x));
    }

    /// @dev Walk a hash chain: apply T for steps start, start + 1, ..., start + steps - 1.
    function chain(bytes32 pubSeed, uint32 leaf, uint32 chainIdx, uint32 start, uint32 steps, bytes32 x)
        internal
        pure
        returns (bytes32)
    {
        for (uint32 i = 0; i < steps; i++) {
            x = T(pubSeed, leaf, chainIdx, start + i, x);
        }
        return x;
    }

    /// @dev Message digest to 67 base-16 digits: 64 nibbles of msgHash (high nibble first),
    ///      followed by the 3-nibble checksum sum(15 - d_i), big-endian.
    function digits(bytes32 msgHash) internal pure returns (uint8[LEN] memory d) {
        uint256 m = uint256(msgHash);
        uint256 csum;

        for (uint256 i = 0; i < LEN1; i++) {
            d[i] = uint8((m >> (252 - 4 * i)) & 15); // nibble i, high first
            csum += 15 - d[i];
        }

        d[LEN1] = uint8((csum >> 8) & 15);
        d[LEN1 + 1] = uint8((csum >> 4) & 15);
        d[LEN1 + 2] = uint8(csum & 15);
    }

    /// @notice Recompute the compressed public key from a signature over `msgHash`.
    /// @param sig 67 * 32 bytes, chain i at sig[32*i : 32*i + 32] (chain i after d_i steps)
    /// @return pkHash keccak256(pubSeed || leaf || pk_0 || ... || pk_66), pk_i is the chain end after 15 steps
    function pkFromSig(bytes32 pubSeed, uint32 leaf, bytes32 msgHash, bytes calldata sig)
        internal
        pure
        returns (bytes32 pkHash)
    {
        require(sig.length == SIG_BYTES, "WOTS: sig length");

        uint8[LEN] memory d = digits(msgHash);
        bytes32[LEN] memory pk;

        for (uint32 i = 0; i < LEN; i++) {
            bytes32 s = bytes32(sig[32 * i:32 * i + 32]);
            pk[i] = chain(pubSeed, leaf, i, d[i], 15 - d[i], s);
        }

        pkHash = keccak256(abi.encodePacked(pubSeed, leaf, pk));
    }

    /// @notice True if sig is a valid WOTS+ signature of msgHash under pkHash.
    function verify(bytes32 pubSeed, uint32 leaf, bytes32 pkHash, bytes32 msgHash, bytes calldata sig)
        internal
        pure
        returns (bool)
    {
        return pkFromSig(pubSeed, leaf, msgHash, sig) == pkHash;
    }
}
