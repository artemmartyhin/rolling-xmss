// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {RollingAccount} from "./RollingAccount.sol";
import {TSFORS} from "src/libraries/TSFORS.sol";
import {TSXMSS} from "src/libraries/TSXMSS.sol";
import {TS_LOG_LIFETIME} from "../libraries/TSParams.sol";

/// @title RollingAccountFrames
/// @notice RollingAccount as the sender of EIP-8141 frame transactions. Experimental: the EIP is a draft.
/// @dev A VERIFY frame runs read-only, so the key cannot roll where the signature is checked, which is
///      what every other path of this account does. The roll moves to a frame of its own, and the VERIFY
///      frame refuses to approve unless that frame is there and certain to take effect:
///
///        frame k      VERIFY  to this account, data `validateFrame()`
///                     checks the signature of the transaction's signature hash under the key in force,
///                     checks frame k+1, approves
///        frame k+1    SENDER  to this account, data `roll(nextRoot)`
///                     installs the next key. The data is part of the signature hash, so the next key is
///                     signed like everything else in the transaction
///        frame k+2…   SENDER  the calls themselves, made by the protocol with this account as the caller
///
///      Frame k+1 is "certain to take effect" when it is a SENDER frame to this account that calls `roll`
///      with one argument, has at least `ROLL_GAS` of execution gas, is not part of an atomic batch (a
///      later frame failing would undo it) and the transaction has no POST_TX frames (their failure
///      undoes every frame). VERIFY frames between k and the roll are skipped, so a sponsor's payment
///      approval can sit there.
///
///      So the property of the other paths holds here too: a signature that is accepted always moves the
///      account to the next key, whatever the calls after it do.
///
///      Recovery is the same shape with `validateRecoveryFrame()` and `rollByRecovery(newRoot)`, and one
///      extra rule: the roll must be the last frame. The recovery key can install a key; it cannot make
///      the account call anything.
///
///      The frame opcodes are reached through `FrameEnv` (frames/FrameEnv.yul), because Solidity
///      cannot emit them: a STATICCALL to read the transaction, a DELEGATECALL to APPROVE. That address
///      is fixed at construction and is trusted code: it runs in this account's context.
///
///      The signature travels as entry 0 of the transaction's `signatures` list with the ARBITRARY scheme,
///      whose bytes are left out of the signature hash.
contract RollingAccountFrames is RollingAccount {
    /*//////////////////////////////////////////////////////////////
                               CONSTANTS
    //////////////////////////////////////////////////////////////*/

    /// @notice Execution gas the roll frame must be given. Rolling writes one existing storage slot. On the
    ///         executable specification of the frames devnet the frame uses 10,911 gas (14,384 for the
    ///         recovery roll, which logs an event); this is several times that, so the frame cannot fail
    ///         for lack of gas. Gas that is not used is not paid for.
    uint256 public constant ROLL_GAS = 50_000;

    uint256 private constant MODE_SENDER = 2;
    uint256 private constant MODE_POST_TX = 3;
    uint256 private constant APPROVE_EXECUTION = 2;

    /// @dev Layout of FrameEnv's answer: eleven words, then the signature bytes. Word 10 is the length of
    ///      the signature, so the answer from that word on is a `bytes` value in memory.
    uint256 private constant ENV_HEAD = 11 * 32;
    uint256 private constant ENV_SIG_WORD = 10 * 32;

    /// @dev Domain tags: a frame signature is never an `execute`, `recover` or user operation signature.
    bytes32 private constant FRAME_TAG = keccak256("RollingAccountFrames.frame");
    bytes32 private constant FRAME_RECOVER_TAG = keccak256("RollingAccountFrames.recover");

    /// @dev Where the frame opcodes live.
    address private immutable _frameEnv;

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

    /// @notice The frame helper address has no code.
    error InvalidFrameEnv();

    /*//////////////////////////////////////////////////////////////
                              CONSTRUCTOR
    //////////////////////////////////////////////////////////////*/

    /// @param pubSeed_ Public seed, left-aligned.
    /// @param root_ Root of hot tree 0, left-aligned.
    /// @param height_ Height of each hot tree.
    /// @param recoveryKey_ FORS recovery key, left-aligned.
    /// @param frameEnv_ Deployed FrameEnv.
    constructor(bytes32 pubSeed_, bytes32 root_, uint256 height_, bytes32 recoveryKey_, address frameEnv_)
        RollingAccount(pubSeed_, root_, height_, recoveryKey_)
    {
        if (frameEnv_.code.length == 0) revert InvalidFrameEnv();
        _frameEnv = frameEnv_;
    }

    /*//////////////////////////////////////////////////////////////
                             VERIFY FRAMES
    //////////////////////////////////////////////////////////////*/

    /// @notice Body of a VERIFY frame for an everyday transaction. Approves, or reverts, which makes the
    ///         transaction invalid.
    /// @dev Reads storage and calls only this account and FrameEnv, as the public mempool rules of the EIP
    ///      require of validation.
    function validateFrame() external {
        (bytes32 sigHash, bytes memory sig, uint256 scope,) = _frame(this.roll.selector);
        if (!this.checkHot(frameDigest(sigHash), sig)) revert BadSignature();
        _approve(scope);
    }

    /// @notice Body of a VERIFY frame for a recovery, signed by the recovery key.
    function validateRecoveryFrame() external {
        (bytes32 sigHash, bytes memory sig, uint256 scope, uint256 framesAfterRoll) =
            _frame(this.rollByRecovery.selector);
        if (framesAfterRoll != 0) revert RecoveryMustOnlyRoll();
        if (!this.checkRecovery(frameRecoverDigest(sigHash), sig)) revert BadSignature();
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

    /// @notice Whether `sig` is a signature of `d` by a one-time key of the current tree.
    /// @dev The same rule as every other path of the account, without the roll. External so that the
    ///      signature, which arrives in memory, can be handed to the verifier as calldata.
    /// @param d Message digest.
    /// @param sig TS-XMSS signature.
    /// @return ok True if valid.
    function checkHot(bytes32 d, bytes calldata sig) external view returns (bool ok) {
        uint256 s = _rootAndNonce;
        uint256 nonce = s & NONCE_MASK;
        (bytes32 seed, uint256 hotHeight,) = _config();
        uint256 treesPerEpochLog = TS_LOG_LIFETIME - hotHeight;
        uint32 leaf;
        (ok, leaf) = TSXMSS.verify(_epochSeed(seed, nonce >> treesPerEpochLog), hotHeight, bytes32(s), d, sig);
        ok = ok && leaf >> hotHeight == nonce & ((1 << treesPerEpochLog) - 1);
    }

    /// @notice Whether `sig` is a signature of `d` by the recovery key.
    /// @param d Message digest.
    /// @param sig FORS signature.
    /// @return True if valid.
    function checkRecovery(bytes32 d, bytes calldata sig) external view returns (bool) {
        (bytes32 seed,, bytes32 recKey) = _config();
        return TSFORS.verify(seed, recKey, d, sig);
    }

    /// @notice Digest the hot signer signs for a frame transaction.
    /// @dev The signature hash already covers the chain, this account, the transaction's nonce and every
    ///      frame, the roll frame with the next key among them.
    /// @param sigHash Signature hash of the transaction as the protocol computes it.
    /// @return The 32-byte message to sign.
    function frameDigest(bytes32 sigHash) public pure returns (bytes32) {
        return keccak256(abi.encode(FRAME_TAG, sigHash));
    }

    /// @notice Digest the recovery key signs for a recovery by frame transaction.
    /// @param sigHash Signature hash of the transaction as the protocol computes it.
    /// @return The 32-byte message to sign.
    function frameRecoverDigest(bytes32 sigHash) public pure returns (bytes32) {
        return keccak256(abi.encode(FRAME_RECOVER_TAG, sigHash));
    }

    /// @notice The contract through which this account reaches the frame opcodes.
    function frameEnv() external view returns (address) {
        return _frameEnv;
    }

    /*//////////////////////////////////////////////////////////////
                               INTERNALS
    //////////////////////////////////////////////////////////////*/

    /// @dev Read the transaction through FrameEnv and require that the frame after this VERIFY frame is a
    ///      roll that is certain to take effect.
    /// @param rollSelector Selector the roll frame must call.
    /// @return sigHash Signature hash of the transaction.
    /// @return sig Bytes of signature entry 0.
    /// @return scope Approval scope this frame is allowed.
    /// @return framesAfterRoll Number of frames after the roll frame.
    function _frame(bytes4 rollSelector)
        private
        view
        returns (bytes32 sigHash, bytes memory sig, uint256 scope, uint256 framesAfterRoll)
    {
        // FrameEnv is fixed at construction and holds no state; outside a frame transaction it halts.
        // slither-disable-next-line low-level-calls
        (bool got, bytes memory env) = _frameEnv.staticcall("");
        if (!got || env.length < ENV_HEAD) revert NoFrameContext();
        bool rollIsSure;
        uint256 self = uint256(uint160(address(this)));
        assembly ("memory-safe") {
            let w := add(env, 32)
            sigHash := mload(w)
            scope := mload(add(w, 32))
            framesAfterRoll := mload(add(w, 288))
            sig := add(w, ENV_SIG_WORD)
            // mode SENDER, to this account, outside any atomic batch, enough gas, data = selector | one word
            rollIsSure := and(
                and(eq(mload(add(w, 64)), MODE_SENDER), eq(mload(add(w, 96)), self)),
                and(
                    and(iszero(mload(add(w, 128))), iszero(lt(mload(add(w, 160)), ROLL_GAS))),
                    and(eq(mload(add(w, 192)), 36), eq(shr(224, mload(add(w, 224))), shr(224, rollSelector)))
                )
            )
            // no POST_TX frames: they form a suffix, so the last frame tells
            rollIsSure := and(rollIsSure, iszero(eq(mload(add(w, 256)), MODE_POST_TX)))
        }
        if (!rollIsSure || env.length != ENV_HEAD + sig.length) revert RollFrameRequired();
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
