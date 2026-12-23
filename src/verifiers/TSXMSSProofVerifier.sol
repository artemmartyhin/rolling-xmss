// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {FrameClaims} from "src/libraries/FrameClaims.sol";
import {TSXMSS} from "src/libraries/TSXMSS.sol";

/// @title TSXMSSProofVerifier
/// @notice Contract verifier of TS-XMSS signatures for the proof frames of EIP-8141. Stateless, deployed
///         once, used by any account. Experimental: the EIP is a draft.
/// @dev A proof frame calls its verifier in the pure context with `key | msg | proof` and reads only
///      whether the call succeeds. Here
///
///        proof = seed (SEED_LEN bytes) | root (N bytes) | TS-XMSS signature
///        key   = FrameClaims.hotKey(seed, root, height, tree)
///
///      The height is the length of the authentication path, and the tree is the one the signing leaf
///      belongs to, so a key names one tree of one account and nothing else can be proved under it.
///      The signature is over FrameClaims.frameDigest(msg).
///
///      The code uses no storage, no context and no calls: what the pure context admits.
contract TSXMSSProofVerifier {
    /// @notice The proof does not prove the claim.
    error BadProof();

    uint256 private constant CLAIM = 64;
    uint256 private constant HEAD = CLAIM + TSXMSS.SEED_LEN + TSXMSS.N;

    /// @notice Succeeds if and only if the proof is a signature of `msg` under `key`.
    fallback(bytes calldata input) external returns (bytes memory) {
        if (input.length < HEAD + TSXMSS.SIG_FIXED) revert BadProof();
        bytes calldata sig = input[HEAD:];
        uint256 path = sig.length - TSXMSS.SIG_FIXED;
        uint256 height = path / TSXMSS.N;
        // The division followed by the multiplication is the test: the path must be whole hash values.
        // forge-lint: disable-next-line(divide-before-multiply)
        if (path != height * TSXMSS.N) revert BadProof();

        bytes32 seed = bytes32(input[CLAIM:CLAIM + TSXMSS.SEED_LEN]);
        bytes32 root = bytes32(input[CLAIM + TSXMSS.SEED_LEN:HEAD]);
        (bool ok, uint32 leaf) =
            TSXMSS.verify(seed, height, root, FrameClaims.frameDigest(bytes32(input[32:CLAIM])), sig);
        if (!ok || bytes32(input[:32]) != FrameClaims.hotKey(seed, root, height, leaf >> height)) revert BadProof();
        return "";
    }
}
