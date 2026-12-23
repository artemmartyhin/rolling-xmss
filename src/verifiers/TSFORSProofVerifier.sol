// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {FrameClaims} from "src/libraries/FrameClaims.sol";
import {TSFORS} from "src/libraries/TSFORS.sol";
import {TS_N, TS_SEED_LEN} from "src/libraries/TSParams.sol";

/// @title TSFORSProofVerifier
/// @notice Contract verifier of the recovery key's signatures (FORS) for the proof frames of EIP-8141.
///         Stateless, deployed once, used by any account. Experimental: the EIP is a draft.
/// @dev Same shape as TSXMSSProofVerifier:
///
///        proof = seed (SEED_LEN bytes) | recovery key (N bytes) | FORS signature
///        key   = FrameClaims.recoveryKey(seed, recovery key)
///
///      The signature is over FrameClaims.frameRecoverDigest(msg).
contract TSFORSProofVerifier {
    /// @notice The proof does not prove the claim.
    error BadProof();

    uint256 private constant CLAIM = 64;
    uint256 private constant HEAD = CLAIM + TS_SEED_LEN + TS_N;

    /// @notice Succeeds if and only if the proof is a signature of `msg` under `key`.
    fallback(bytes calldata input) external returns (bytes memory) {
        if (input.length < HEAD) revert BadProof();
        bytes32 seed = bytes32(input[CLAIM:CLAIM + TS_SEED_LEN]);
        bytes32 recKey = bytes32(input[CLAIM + TS_SEED_LEN:HEAD]);
        if (
            bytes32(input[:32]) != FrameClaims.recoveryKey(seed, recKey)
                || !TSFORS.verify(seed, recKey, FrameClaims.frameRecoverDigest(bytes32(input[32:CLAIM])), input[HEAD:])
        ) revert BadProof();
        return "";
    }
}
