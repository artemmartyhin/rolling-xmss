// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {TSXMSS} from "../libraries/TSXMSS.sol";
import {TS_LOG_LIFETIME, TS_N_SHIFT, TS_SEED_LEN} from "../libraries/TSParams.sol";

/// @title RollingAccount
/// @notice Smart account owned by a rolling chain of tiny TS-XMSS trees: one tree per transaction.
/// @dev Transaction number n is signed by a leaf of tree n, i.e. one of the global leaves
///      [n << height, (n + 1) << height), and carries the root of tree n + 1, which becomes the owner key
///      as soon as the transaction lands.
///
///      Why tiny trees:
///      - the signer never precomputes a big tree. Per transaction it derives the 2^height one-time keys
///        of the next tree instead of 2^10 of them up front;
///      - there is no rotation transaction and the account never runs out of signatures;
///      - the 2^height leaves of a tree are the budget for changing your mind: each DIFFERENT message
///        signed for transaction n must use its own leaf. Re-sending the same signed message costs
///        nothing. With one key per transaction (height 0) a replaced transaction would reuse a key.
///
///      The nonce is the tree index, so there is no leaf bookkeeping: when a transaction lands the root
///      is replaced and the whole tree is dead.
///
///      Recovery: if every leaf of the current tree was spent on messages that never landed, or the hot
///      signer lost its state, the cold recovery tree (leaves from 2^31 up) installs a new root. It has
///      2^recoveryHeight uses, tracked by a monotonic counter. It shares the PUBLIC seed with the hot
///      trees, but its keys must come from a different SECRET seed kept elsewhere: recovery is only worth
///      something if stealing the hot signer does not also yield the recovery keys. The contract cannot
///      check that; it is a requirement on the signer.
///
///      A failed inner call still rolls the key: the signature is public by then, so reverting would
///      leave it replayable.
///
///      Not audited. Not safe against a signer that reuses a leaf for two different messages.
contract RollingAccount {
    /*//////////////////////////////////////////////////////////////
                                 TYPES
    //////////////////////////////////////////////////////////////*/

    /// @notice One call of a batch.
    /// @param to Callee.
    /// @param value ETH to send with the call.
    /// @param data Calldata for the callee.
    struct Call {
        address to;
        uint256 value;
        bytes data;
    }

    /*//////////////////////////////////////////////////////////////
                               CONSTANTS
    //////////////////////////////////////////////////////////////*/

    /// @dev First leaf index of the recovery tree. Hot trees live strictly below it, so the two key sets
    ///      never share a hash tweak.
    uint32 internal constant RECOVERY_BASE = 0x8000_0000;

    /// @dev The owner slot holds the root in its high N bytes and the nonce in the bits below.
    uint256 internal constant NONCE_MASK = (1 << TS_N_SHIFT) - 1;

    /// @dev Domain tags: an `execute` signature can never be used as a `recover` signature or vice versa.
    bytes32 private constant EXEC_TAG = keccak256("RollingAccount.execute");
    bytes32 private constant BATCH_TAG = keccak256("RollingAccount.executeBatch");
    bytes32 private constant RECOVER_TAG = keccak256("RollingAccount.recover");

    /*//////////////////////////////////////////////////////////////
                                STORAGE
    //////////////////////////////////////////////////////////////*/

    /// @dev Configuration of a directly deployed account. A clone reads its own instead, see `_config`.
    bytes32 private immutable _pubSeed;
    uint256 private immutable _height;
    bytes32 private immutable _recoveryRoot;
    uint256 private immutable _recoveryHeight;

    /// @dev Root of tree number `nonce` (high N bytes) and the nonce (low bits). One slot per transaction.
    uint256 internal _rootAndNonce;

    /// @dev Number of recovery leaves burned so far: the next acceptable one is RECOVERY_BASE + this.
    ///      Its own slot, so that `execute` never touches it, and zero until the first recovery, so that
    ///      creating an account does not pay for it.
    uint32 internal _recoveryUsed;

    /*//////////////////////////////////////////////////////////////
                                 EVENTS
    //////////////////////////////////////////////////////////////*/

    /// @notice A signed call was accepted and ownership moved to the next tree.
    /// @param nonce Transaction number, equal to the index of the tree that signed it.
    /// @param to Callee.
    /// @param leaf Global index of the one-time key that signed.
    /// @param value ETH sent with the call.
    /// @param success Whether the inner call succeeded. The key rolls either way.
    event Executed(uint64 indexed nonce, address indexed to, uint32 leaf, uint256 value, bool success);

    /// @notice A signed batch was accepted and ownership moved to the next tree.
    /// @param nonce Transaction number, equal to the index of the tree that signed it.
    /// @param leaf Global index of the one-time key that signed.
    /// @param calls Number of calls in the batch.
    /// @param success Whether every call succeeded. If not, none of them took effect. The key rolls either way.
    event BatchExecuted(uint64 indexed nonce, uint32 leaf, uint256 calls, bool success);

    /// @notice The recovery tree skipped the current hot tree and installed a new root.
    /// @param nonce Number of the tree that was skipped.
    /// @param recoveryLeaf Global index of the recovery key that signed.
    /// @param newRoot Root now in force (tree `nonce + 1`).
    event Recovered(uint64 indexed nonce, uint32 recoveryLeaf, bytes32 newRoot);

    /*//////////////////////////////////////////////////////////////
                                 ERRORS
    //////////////////////////////////////////////////////////////*/

    /// @notice The signature does not verify against the key in force for the digest being authorised, or
    ///         its leaf does not belong to the tree of the current transaction number.
    error BadSignature();

    /// @notice The recovery leaf was already used, or skipped by a later one.
    error RecoveryLeafSpent(uint32 leaf, uint32 next);

    /// @notice `runBatch` is an internal step of `executeBatch` and only the account may call it.
    error OnlySelf();

    /// @notice A call of a batch failed, which undoes the whole batch.
    /// @param index Position of the failing call.
    error BatchCallFailed(uint256 index);

    /// @notice Constructor arguments outside the supported range.
    error InvalidHeight();

    /// @notice The configured hash length leaves fewer than 48 bits for the nonce.
    error UnsupportedHashLength();

    /*//////////////////////////////////////////////////////////////
                              CONSTRUCTOR
    //////////////////////////////////////////////////////////////*/

    /// @param pubSeed_ Public seed, left-aligned (TSXMSS.SEED_LEN bytes are used).
    /// @param root_ Root of hot tree 0, left-aligned.
    /// @param height_ Height of every hot tree, at most 8.
    /// @param recoveryRoot_ Root of the recovery tree (leaves from 2^31), left-aligned.
    /// @param recoveryHeight_ Height of the recovery tree, at most 16.
    constructor(bytes32 pubSeed_, bytes32 root_, uint256 height_, bytes32 recoveryRoot_, uint256 recoveryHeight_) {
        if (height_ > 8 || recoveryHeight_ > 16) revert InvalidHeight();
        if (TS_N_SHIFT < 48) revert UnsupportedHashLength();
        _pubSeed = pubSeed_;
        _height = height_;
        _recoveryRoot = recoveryRoot_;
        _recoveryHeight = recoveryHeight_;
        _rootAndNonce = uint256(root_) & ~NONCE_MASK;
    }

    /// @notice Accept plain ETH transfers.
    receive() external payable {}

    /*//////////////////////////////////////////////////////////////
                            STATE-CHANGING
    //////////////////////////////////////////////////////////////*/

    /// @notice Execute a call authorised by the current tree and hand ownership to the next tree.
    /// @dev Anyone may relay. The key rolls before the inner call, so the call cannot re-enter with the
    ///      same signature, and it rolls even if the call fails.
    /// @param to Callee.
    /// @param value ETH to send with the call.
    /// @param data Calldata for the callee.
    /// @param nextRoot Root of tree `nonce + 1`, left-aligned. Covered by the signature.
    /// @param sig TS-XMSS signature of `digest(to, value, data, nextRoot)` by a leaf of tree `nonce`.
    /// @return success Result of the inner call.
    /// @return ret Return data of the inner call.
    // The owner may call any address, including the zero address: `to` is covered by the signature.
    // forge-lint: disable-next-line(missing-zero-check)
    function execute(address to, uint256 value, bytes calldata data, bytes32 nextRoot, bytes calldata sig)
        external
        payable
        returns (bool success, bytes memory ret)
    {
        (uint64 nonce, uint32 leaf) = _roll(digest(to, value, data, nextRoot), nextRoot, sig);
        // An account exists to make arbitrary calls chosen by its owner: the callee and the value are
        // covered by the signature, and all state is final before the call. The event reports the outcome
        // of the call, so it has to follow it.
        // slither-disable-start low-level-calls,arbitrary-send-eth,missing-zero-check,reentrancy-events
        // forge-lint: disable-next-line(low-level-calls, arbitrary-send-eth, missing-zero-check)
        (success, ret) = to.call{value: value}(data);
        // forge-lint: disable-next-line(reentrancy-events)
        emit Executed(nonce, to, leaf, value, success);
        // slither-disable-end low-level-calls,arbitrary-send-eth,missing-zero-check,reentrancy-events
    }

    /// @notice Execute several calls under one signature and hand ownership to the next tree.
    /// @dev The batch is atomic: if any call fails, none of them takes effect. The key still rolls,
    ///      because the signature is public by then. Atomicity comes from running the calls in a
    ///      self-call that reverts as a whole.
    /// @param calls Calls to make, in order.
    /// @param nextRoot Root of tree `nonce + 1`, left-aligned. Covered by the signature.
    /// @param sig TS-XMSS signature of `batchDigest(calls, nextRoot)` by a leaf of tree `nonce`.
    /// @return success True if every call succeeded.
    function executeBatch(Call[] calldata calls, bytes32 nextRoot, bytes calldata sig)
        external
        payable
        returns (bool success)
    {
        (uint64 nonce, uint32 leaf) = _roll(batchDigest(calls, nextRoot), nextRoot, sig);
        try this.runBatch(calls) {
            success = true;
        } catch {
            success = false;
        }
        // The event reports the outcome of the calls, so it has to follow them. State is final before them.
        // slither-disable-start reentrancy-events
        // forge-lint: disable-next-line(reentrancy-events)
        emit BatchExecuted(nonce, leaf, calls.length, success);
        // slither-disable-end reentrancy-events
    }

    /// @notice Make the calls of a batch. Reverts if any of them fails.
    /// @dev Second half of `executeBatch`, external only so that it can be reverted as a unit.
    /// @param calls Calls to make, in order.
    function runBatch(Call[] calldata calls) external {
        if (msg.sender != address(this)) revert OnlySelf();
        for (uint256 i = 0; i < calls.length; ++i) {
            // Same reasoning as in `execute`: the owner signed these callees and values. A failing call
            // must undo the whole batch, hence the revert inside the loop.
            // slither-disable-start low-level-calls,arbitrary-send-eth,calls-loop,missing-zero-check
            // forge-lint: disable-next-line(low-level-calls, arbitrary-send-eth, calls-loop, unused-return)
            (bool ok,) = calls[i].to.call{value: calls[i].value}(calls[i].data);
            // slither-disable-end low-level-calls,arbitrary-send-eth,calls-loop,missing-zero-check
            // forge-lint: disable-next-line(require-revert-in-loop)
            if (!ok) revert BatchCallFailed(i);
        }
    }

    /// @notice Skip the current hot tree and install a new root, authorised by the cold recovery tree.
    /// @dev Burns the recovery leaf used and every lower one.
    /// @param newRoot Root of tree `nonce + 1`, left-aligned.
    /// @param sig TS-XMSS signature of `recoverDigest(newRoot)` by an unspent recovery leaf.
    function recover(bytes32 newRoot, bytes calldata sig) external {
        uint32 leaf;
        {
            (bytes32 seed,, bytes32 recRoot, uint256 recHeight) = _config();
            bool ok;
            (ok, leaf) = TSXMSS.verify(seed, recHeight, recRoot, recoverDigest(newRoot), sig);
            if (!ok) revert BadSignature();
        }
        uint32 next = recoveryNext();
        if (leaf < next) revert RecoveryLeafSpent(leaf, next);

        // The nonce never exceeds 2^32 (a 32-bit leaf index must cover it), so the cast is lossless.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 nonce = uint64(_rootAndNonce & NONCE_MASK);
        _rootAndNonce = (uint256(newRoot) & ~NONCE_MASK) | (uint256(nonce) + 1);
        _recoveryUsed = leaf + 1 - RECOVERY_BASE;
        emit Recovered(nonce, leaf, newRoot);
    }

    /*//////////////////////////////////////////////////////////////
                                 VIEWS
    //////////////////////////////////////////////////////////////*/

    /// @notice The key in force and the recovery counter.
    /// @return root Root of hot tree number `nonce`, left-aligned.
    /// @return nonce Transactions accepted so far.
    /// @return recNext Smallest recovery leaf index still acceptable.
    function state() external view returns (bytes32 root, uint64 nonce, uint32 recNext) {
        uint256 s = _rootAndNonce;
        // forge-lint: disable-next-line(unsafe-typecast)
        return (bytes32(s & ~NONCE_MASK), uint64(s & NONCE_MASK), recoveryNext());
    }

    /// @notice Public seed of the key, left-aligned. Part of every hash tweak.
    function pubSeed() external view returns (bytes32 seed) {
        (seed,,,) = _config();
    }

    /// @notice Height of each hot tree: a transaction has 2^height one-time keys to choose from.
    function height() external view returns (uint256 h) {
        (, h,,) = _config();
    }

    /// @notice Root of the cold recovery tree, left-aligned.
    function recoveryRoot() external view returns (bytes32 root) {
        (,, root,) = _config();
    }

    /// @notice Height of the recovery tree: the account can be recovered 2^recoveryHeight times.
    function recoveryHeight() external view returns (uint256 h) {
        (,,, h) = _config();
    }

    /// @notice Smallest recovery leaf index still acceptable.
    function recoveryNext() public view returns (uint32) {
        return RECOVERY_BASE + _recoveryUsed;
    }

    /// @notice Digest the hot signer signs for `execute`.
    /// @dev Bound to the chain, this account and the current nonce.
    /// @param to Callee.
    /// @param value ETH to send with the call.
    /// @param data Calldata for the callee.
    /// @param nextRoot Root of tree `nonce + 1`.
    /// @return The 32-byte message to sign.
    function digest(address to, uint256 value, bytes calldata data, bytes32 nextRoot) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                EXEC_TAG, block.chainid, address(this), _rootAndNonce & NONCE_MASK, to, value, keccak256(data), nextRoot
            )
        );
    }

    /// @notice Digest the hot signer signs for `executeBatch`.
    /// @dev Bound to the chain, this account and the current nonce.
    /// @param calls Calls to make, in order.
    /// @param nextRoot Root of tree `nonce + 1`.
    /// @return The 32-byte message to sign.
    function batchDigest(Call[] calldata calls, bytes32 nextRoot) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                BATCH_TAG,
                block.chainid,
                address(this),
                _rootAndNonce & NONCE_MASK,
                keccak256(abi.encode(calls)),
                nextRoot
            )
        );
    }

    /// @notice Digest the recovery signer signs for `recover`.
    /// @param newRoot Root of tree `nonce + 1`.
    /// @return The 32-byte message to sign.
    function recoverDigest(bytes32 newRoot) public view returns (bytes32) {
        return keccak256(abi.encode(RECOVER_TAG, block.chainid, address(this), _rootAndNonce & NONCE_MASK, newRoot));
    }

    /*//////////////////////////////////////////////////////////////
                                INTERNAL
    //////////////////////////////////////////////////////////////*/

    /// @dev The account's fixed parameters. A directly deployed account keeps them as immutables; a clone
    ///      overrides this to read them from its own code.
    /// @return seed Public seed, left-aligned.
    /// @return hotHeight Height of each hot tree.
    /// @return recRoot Root of the recovery tree, left-aligned.
    /// @return recHeight Height of the recovery tree.
    function _config()
        internal
        view
        virtual
        returns (bytes32 seed, uint256 hotHeight, bytes32 recRoot, uint256 recHeight)
    {
        return (_pubSeed, _height, _recoveryRoot, _recoveryHeight);
    }

    /// @dev Check `sig` over `d` against the current tree and, if it is valid, hand ownership to `nextRoot`.
    ///      Changes nothing when it returns false.
    /// @return ok Whether the signature was accepted.
    /// @return nonce Number of the transaction just authorised.
    /// @return leaf Global index of the one-time key that signed.
    function _tryRoll(bytes32 d, bytes32 nextRoot, bytes calldata sig)
        internal
        returns (bool ok, uint64 nonce, uint32 leaf)
    {
        uint256 s = _rootAndNonce;
        // forge-lint: disable-next-line(unsafe-typecast)
        nonce = uint64(s & NONCE_MASK);
        (bytes32 seed, uint256 hotHeight,,) = _config();
        // A public seed is sized for 2^TS_LOG_LIFETIME one-time keys. Transactions are grouped into epochs
        // of that many leaves; each epoch has its own seed and counts its trees from zero.
        uint256 treesPerEpochLog = TS_LOG_LIFETIME - hotHeight;
        uint256 tree = nonce & ((1 << treesPerEpochLog) - 1);
        (ok, leaf) = TSXMSS.verify(_epochSeed(seed, nonce >> treesPerEpochLog), hotHeight, bytes32(s), d, sig);
        // The root already binds the tree index (it is hashed into every node), so the second condition
        // cannot fail for a root that was built for this tree. It is kept as an explicit invariant: the
        // leaf must be one of the 2^height leaves of the tree this transaction number maps to, which also
        // keeps every hot leaf below 2^TS_LOG_LIFETIME and far from RECOVERY_BASE.
        ok = ok && leaf >> hotHeight == tree;
        if (ok) _rootAndNonce = (uint256(nextRoot) & ~NONCE_MASK) | (uint256(nonce) + 1);
    }

    /// @dev Public seed of an epoch: the account's seed for epoch 0, afterwards a hash of it and the epoch
    ///      number. Later seeds are public and predictable, like the first one; what they add is a fresh
    ///      set of tweaks, so that no seed ever covers more one-time keys than it was sized for.
    function _epochSeed(bytes32 seed, uint256 epoch) internal pure returns (bytes32 derived) {
        if (epoch == 0) return seed;
        assembly ("memory-safe") {
            mstore(0x00, seed)
            mstore(TS_SEED_LEN, shl(224, epoch))
            derived := keccak256(0x00, add(TS_SEED_LEN, 4))
        }
    }

    /// @dev `_tryRoll` that reverts with BadSignature instead of returning false.
    function _roll(bytes32 d, bytes32 nextRoot, bytes calldata sig) private returns (uint64 nonce, uint32 leaf) {
        bool ok;
        (ok, nonce, leaf) = _tryRoll(d, nextRoot, sig);
        if (!ok) revert BadSignature();
    }
}
