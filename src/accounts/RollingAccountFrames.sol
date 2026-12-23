// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {RollingAccount} from "./RollingAccount.sol";
import {FrameClaims} from "src/libraries/FrameClaims.sol";
import {TS_LOG_LIFETIME} from "../libraries/TSParams.sol";

/// @title RollingAccountFrames
/// @notice RollingAccount as the sender of EIP-8141 frame transactions. Experimental: the EIP is a draft.
/// @dev A frame transaction carries its signatures in leading PROOF frames. Each proves a claim
///      (verifier, key, msg): the verifier, a contract run in the pure context, accepted a proof for the
///      key and the message. The account's VERIFY frame tests for the claim it wants and approves. It runs
///      read-only, so the key cannot roll where the signature is accepted, which is what every other path
///      of this account does. The roll moves to a frame of its own, and the VERIFY frame refuses to
///      approve unless that frame is there and certain to take effect:
///
///        frame 0      PROOF   to the TS-XMSS proof verifier, data `key | 0 | seed | root | signature`
///                     a zero message stands for the transaction's signature hash
///        frame k      VERIFY  to this account, data `validateFrame()`
///                     tests for the claim of the key in force over the signature hash, checks the roll
///                     frame, approves
///        frame k+1    SENDER  to this account, data `roll(nextRoot)`
///                     installs the next key. The data is part of the signature hash, so the next key is
///                     signed like everything else in the transaction
///        frame k+2…   SENDER  the calls themselves, made by the protocol with this account as the caller
///
///      Frame k+1 is "certain to take effect" when it is a SENDER frame to this account that calls `roll`
///      with one argument, carries no value (`roll` takes none and would revert), has at least `ROLL_GAS`
///      of execution gas, is not part of an atomic batch (a later frame failing would undo it) and the
///      transaction has no ASSERT frames (one failing undoes every frame after the approval). VERIFY
///      frames between k and the roll are skipped, so a sponsor's payment approval can sit there.
///
///      So the property of the other paths holds here too: a signature that is accepted always moves the
///      account to the next key, whatever the calls after it do.
///
///      Recovery is the same shape with the FORS proof verifier, `validateRecoveryFrame()` and
///      `rollByRecovery(newRoot)`, and one extra rule: the roll must be the last frame. The recovery key
///      can install a key; it cannot make the account call anything.
///
///      The frame opcodes are reached through `FrameEnv` (frames/FrameEnv.yul), because Solidity
///      cannot emit them: a STATICCALL to read the transaction, a DELEGATECALL to APPROVE. That address
///      and the two verifiers are fixed at construction and are trusted code.
contract RollingAccountFrames is RollingAccount {
    /*//////////////////////////////////////////////////////////////
                               CONSTANTS
    //////////////////////////////////////////////////////////////*/

    /// @notice Execution gas the roll frame must be given. Rolling writes one existing storage slot. On the
    ///         executable specification the frame uses about 11,000 gas (14,400 for the recovery roll,
    ///         which logs an event); this is several times that, so the frame cannot fail for lack of gas.
    ///         Gas that is not used is not paid for.
    uint256 public constant ROLL_GAS = 50_000;

    uint256 private constant MODE_SENDER = 2;
    uint256 private constant MODE_ASSERT = 4;
    uint256 private constant APPROVE_EXECUTION = 2;

    /// @dev Length of FrameEnv's answer: eleven words.
    uint256 private constant ENV_LEN = 11 * 32;

    /// @dev Where the frame opcodes live.
    address private immutable _frameEnv;

    /// @dev Proof verifiers whose claims this account accepts.
    address private immutable _hotVerifier;
    address private immutable _recoveryVerifier;

    /*//////////////////////////////////////////////////////////////
                                 ERRORS
    //////////////////////////////////////////////////////////////*/

    /// @notice The transaction is not a frame transaction, or has no frame after the VERIFY frame.
    error NoFrameContext();

    /// @notice The frame after the VERIFY frame is not a roll that is certain to take effect.
    error RollFrameRequired();

    /// @notice A recovery transaction may contain nothing after its roll.
    error RecoveryMustOnlyRoll();

    /// @notice The protocol refused the approval.
    error ApprovalRefused();

    /// @notice The frame helper or a proof verifier has no code.
    error InvalidFrameEnv();

    /*//////////////////////////////////////////////////////////////
                              CONSTRUCTOR
    //////////////////////////////////////////////////////////////*/

    /// @param pubSeed_ Public seed, left-aligned.
    /// @param root_ Root of hot tree 0, left-aligned.
    /// @param height_ Height of each hot tree.
    /// @param recoveryKey_ FORS recovery key, left-aligned.
    /// @param frameEnv_ Deployed FrameEnv.
    /// @param hotVerifier_ Deployed TSXMSSProofVerifier.
    /// @param recoveryVerifier_ Deployed TSFORSProofVerifier.
    constructor(
        bytes32 pubSeed_,
        bytes32 root_,
        uint256 height_,
        bytes32 recoveryKey_,
        address frameEnv_,
        address hotVerifier_,
        address recoveryVerifier_
    ) RollingAccount(pubSeed_, root_, height_, recoveryKey_) {
        if (frameEnv_.code.length == 0 || hotVerifier_.code.length == 0 || recoveryVerifier_.code.length == 0) {
            revert InvalidFrameEnv();
        }
        _frameEnv = frameEnv_;
        _hotVerifier = hotVerifier_;
        _recoveryVerifier = recoveryVerifier_;
    }

    /*//////////////////////////////////////////////////////////////
                             VERIFY FRAMES
    //////////////////////////////////////////////////////////////*/

    /// @notice Body of a VERIFY frame for an everyday transaction. Approves, or reverts, which makes the
    ///         transaction invalid.
    /// @dev Reads this account's storage and calls only FrameEnv.
    function validateFrame() external {
        (bool proved, uint256 scope,) = _frame(_hotVerifier, hotClaimKey(), this.roll.selector);
        if (!proved) revert BadSignature();
        _approve(scope);
    }

    /// @notice Body of a VERIFY frame for a recovery, signed by the recovery key.
    function validateRecoveryFrame() external {
        (bool proved, uint256 scope, uint256 framesAfterRoll) =
            _frame(_recoveryVerifier, recoveryClaimKey(), this.rollByRecovery.selector);
        if (framesAfterRoll != 0) revert RecoveryMustOnlyRoll();
        if (!proved) revert BadSignature();
        _approve(scope);
    }

    /*//////////////////////////////////////////////////////////////
                              ROLL FRAMES
    //////////////////////////////////////////////////////////////*/

    /// @notice Install the next key. Body of the SENDER frame that follows `validateFrame`.
    /// @dev Only the account itself can call it. In a frame transaction that is a SENDER frame, which the
    ///      protocol runs only after this account approved; outside one it is a call the account makes
    ///      through `execute`, which the owner signed.
    /// @param nextRoot Root of tree `nonce + 1`, left-aligned.
    function roll(bytes32 nextRoot) external {
        if (msg.sender != address(this)) revert OnlySelf();
        _install(nextRoot);
    }

    /// @notice Install a new key after a recovery. Body of the SENDER frame that follows
    ///         `validateRecoveryFrame`.
    /// @param newRoot Root of tree `nonce + 1`, left-aligned.
    function rollByRecovery(bytes32 newRoot) external {
        if (msg.sender != address(this)) revert OnlySelf();
        emit Recovered(_install(newRoot), newRoot);
    }

    /*//////////////////////////////////////////////////////////////
                                 VIEWS
    //////////////////////////////////////////////////////////////*/

    /// @notice Key of the claim a proof frame must prove for the next everyday transaction, under
    ///         `hotVerifier()` and over the transaction's signature hash.
    /// @dev It names the tree in force: its epoch seed, its root, its height and its number.
    /// @return The 32-byte claim key.
    function hotClaimKey() public view returns (bytes32) {
        uint256 s = _rootAndNonce;
        uint256 nonce = s & NONCE_MASK;
        (bytes32 seed, uint256 hotHeight,) = _config();
        uint256 treesPerEpochLog = TS_LOG_LIFETIME - hotHeight;
        return FrameClaims.hotKey(
            _epochSeed(seed, nonce >> treesPerEpochLog), bytes32(s), hotHeight, nonce & ((1 << treesPerEpochLog) - 1)
        );
    }

    /// @notice Key of the claim a proof frame must prove for a recovery, under `recoveryVerifier()` and
    ///         over the transaction's signature hash.
    /// @return The 32-byte claim key.
    function recoveryClaimKey() public view returns (bytes32) {
        (bytes32 seed,, bytes32 recKey) = _config();
        return FrameClaims.recoveryKey(seed, recKey);
    }

    /// @notice Digest the hot signer signs for a frame transaction.
    /// @dev The signature hash already covers the chain, this account, the transaction's nonce and every
    ///      frame, the roll frame with the next key among them.
    /// @param sigHash Signature hash of the transaction as the protocol computes it.
    /// @return The 32-byte message to sign.
    function frameDigest(bytes32 sigHash) public pure returns (bytes32) {
        return FrameClaims.frameDigest(sigHash);
    }

    /// @notice Digest the recovery key signs for a recovery by frame transaction.
    /// @param sigHash Signature hash of the transaction as the protocol computes it.
    /// @return The 32-byte message to sign.
    function frameRecoverDigest(bytes32 sigHash) public pure returns (bytes32) {
        return FrameClaims.frameRecoverDigest(sigHash);
    }

    /// @notice The contract through which this account reaches the frame opcodes.
    function frameEnv() external view returns (address) {
        return _frameEnv;
    }

    /// @notice The proof verifier of everyday signatures.
    function hotVerifier() external view returns (address) {
        return _hotVerifier;
    }

    /// @notice The proof verifier of recovery signatures.
    function recoveryVerifier() external view returns (address) {
        return _recoveryVerifier;
    }

    /*//////////////////////////////////////////////////////////////
                               INTERNALS
    //////////////////////////////////////////////////////////////*/

    /// @dev Read the transaction through FrameEnv and require that the frame after this VERIFY frame is a
    ///      roll that is certain to take effect.
    /// @param verifier Proof verifier of the claim to test for.
    /// @param key Key of the claim to test for.
    /// @param rollSelector Selector the roll frame must call.
    /// @return proved Whether the transaction proves the claim over its signature hash.
    /// @return scope Approval scope this frame is allowed.
    /// @return framesAfterRoll Number of frames after the roll frame.
    function _frame(address verifier, bytes32 key, bytes4 rollSelector)
        private
        view
        returns (bool proved, uint256 scope, uint256 framesAfterRoll)
    {
        // FrameEnv is fixed at construction and holds no state; outside a frame transaction it halts.
        // slither-disable-next-line low-level-calls
        (bool got, bytes memory env) = _frameEnv.staticcall(abi.encode(verifier, key));
        if (!got || env.length != ENV_LEN) revert NoFrameContext();
        bool rollIsSure;
        uint256 self = uint256(uint160(address(this)));
        assembly ("memory-safe") {
            let w := add(env, 32)
            proved := eq(mload(w), 1)
            scope := mload(add(w, 32))
            framesAfterRoll := mload(add(w, 320))
            // mode SENDER, to this account, outside any atomic batch, enough gas, no value,
            // data = selector | one word
            rollIsSure := and(
                and(
                    and(eq(mload(add(w, 64)), MODE_SENDER), eq(mload(add(w, 96)), self)),
                    and(iszero(mload(add(w, 128))), iszero(lt(mload(add(w, 160)), ROLL_GAS)))
                ),
                and(
                    iszero(mload(add(w, 192))),
                    and(eq(mload(add(w, 224)), 36), eq(shr(224, mload(add(w, 256))), shr(224, rollSelector)))
                )
            )
            // no ASSERT frames: they form a suffix, so the last frame tells
            rollIsSure := and(rollIsSure, iszero(eq(mload(add(w, 288)), MODE_ASSERT)))
        }
        if (!rollIsSure) revert RollFrameRequired();
        if (scope & APPROVE_EXECUTION == 0) revert ApprovalRefused();
    }

    /// @dev APPROVE with everything this frame is allowed: execution, and payment unless a sponsor pays.
    function _approve(uint256 scope) private {
        // The frame opcodes exist only as raw bytes; FrameEnv is the trusted, immutable place for them.
        // slither-disable-next-line low-level-calls,controlled-delegatecall
        (bool approved,) = _frameEnv.delegatecall(abi.encodePacked(uint8(scope)));
        if (!approved) revert ApprovalRefused();
    }

    /// @dev Replace the key in force and count the transaction.
    /// @return nonce The transaction number that was current.
    function _install(bytes32 root) private returns (uint64 nonce) {
        // forge-lint: disable-next-line(unsafe-typecast)
        nonce = uint64(_rootAndNonce & NONCE_MASK);
        _rootAndNonce = (uint256(root) & ~NONCE_MASK) | (uint256(nonce) + 1);
    }
}
