// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// The two verifiers are imported by project path, not by relative path, so that the `formal` build
// profile can put an oracle in their place and check this contract's logic for every answer (test/formal).
// Sizes are taken from TSParams and not from the libraries for the same reason: the oracles have none.
import {TSFORS} from "src/libraries/TSFORS.sol";
import {TSXMSS} from "src/libraries/TSXMSS.sol";
import {IRollingKeyAccount} from "../interfaces/IRollingKeyAccount.sol";
import {
    TS_FORS_SCHEME_ID,
    TS_FORS_SIGS,
    TS_LOG_LIFETIME,
    TS_N_SHIFT,
    TS_SCHEME_ID,
    TS_SEED_LEN
} from "../libraries/TSParams.sol";

/// @dev Largest height of a hot tree: 256 one-time keys for one transaction.
uint256 constant MAX_TREE_HEIGHT = 8;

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
///      signer lost its state, the recovery key installs a new root. It is a FORS key (TSFORS), a few-time
///      scheme that needs no signer state: what a signature reveals is decided by the message. So the one
///      key that has to work when all state is gone works from its seed alone. It keeps full strength
///      for 16 recoveries and weakens gradually after that. It shares the PUBLIC seed with the hot trees,
///      but its secret must be a different one kept elsewhere: recovery is only worth something if
///      stealing the hot signer does not also yield the recovery key. The contract cannot check that.
///
///      A failed inner call still rolls the key: the signature is public by then, so reverting would
///      leave it replayable.
///
///      Not audited. Not safe against a signer that reuses a leaf for two different messages.
contract RollingAccount is IRollingKeyAccount {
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

    /// @dev The owner slot holds the root in its high N bytes and the nonce in the bits below.
    uint256 internal constant NONCE_MASK = (1 << TS_N_SHIFT) - 1;

    /// @dev The word that carries the next root to `execute` and `executeBatch` has room below the root:
    ///      at least 48 bits in every parameter set, see the constructor. Its low 32 bits are the gas
    ///      floor of the call. They are under the signature with the rest of the word and cost no calldata
    ///      of their own, which matters where a transaction pays for every byte.
    uint256 private constant GAS_FLOOR_MASK = 0xffffffff;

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
    bytes32 private immutable _recoveryKey;

    /// @dev Root of tree number `nonce` (high N bytes) and the nonce (low bits). One slot per transaction.
    uint256 internal _rootAndNonce;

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

    /*//////////////////////////////////////////////////////////////
                                 ERRORS
    //////////////////////////////////////////////////////////////*/

    /// @notice The signature does not verify against the key in force for the digest being authorised, or
    ///         its leaf does not belong to the tree of the current transaction number.
    error BadSignature();

    /// @notice `runBatch` is an internal step of `executeBatch` and only the account may call it.
    error OnlySelf();

    /// @notice A call of a batch failed, which undoes the whole batch.
    /// @param index Position of the failing call.
    error BatchCallFailed(uint256 index);

    /// @notice The transaction left the account less gas for its call than the owner signed for. Nothing
    ///         changed: the key did not roll and the same signature can be relayed again with more gas.
    error InsufficientGas();

    /// @notice Constructor arguments outside the supported range.
    error InvalidHeight();

    /// @notice The configured hash length leaves fewer than 48 bits for the nonce.
    error UnsupportedHashLength();

    /*//////////////////////////////////////////////////////////////
                              CONSTRUCTOR
    //////////////////////////////////////////////////////////////*/

    /// @param pubSeed_ Public seed, left-aligned (TSXMSS.SEED_LEN bytes are used).
    /// @param root_ Root of hot tree 0, left-aligned.
    /// @param height_ Height of every hot tree, at most MAX_TREE_HEIGHT.
    /// @param recoveryKey_ FORS recovery key, left-aligned.
    constructor(bytes32 pubSeed_, bytes32 root_, uint256 height_, bytes32 recoveryKey_) {
        if (height_ > MAX_TREE_HEIGHT) revert InvalidHeight();
        if (TS_N_SHIFT < 48) revert UnsupportedHashLength();
        _pubSeed = pubSeed_;
        _height = height_;
        _recoveryKey = recoveryKey_;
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
    ///
    ///      Whoever relays chooses the gas of the transaction, and a call receives at most 63/64 of what is
    ///      left (EIP-150). Without a floor a relayer could give just enough for the signature check and
    ///      let the call run out of gas, which would spend the key on a call that never had a chance. So
    ///      the owner signs a floor: the low 32 bits of `nextRoot` are the gas the account must still have
    ///      when it makes the call, or the whole transaction reverts. Zero means no floor. A wallet sets it
    ///      to what the call needs, times 64/63, with a margin.
    /// @param to Callee.
    /// @param value ETH to send with the call.
    /// @param data Calldata for the callee.
    /// @param nextRoot Root of tree `nonce + 1`, left-aligned, and the gas floor in the low 32 bits. Covered
    ///        by the signature.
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
        if (gasleft() < uint256(nextRoot) & GAS_FLOOR_MASK) revert InsufficientGas();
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
    /// @param nextRoot Root of tree `nonce + 1`, left-aligned, and in the low 32 bits the gas the account
    ///        must still have when it starts the batch, see `execute`. Covered by the signature.
    /// @param sig TS-XMSS signature of `batchDigest(calls, nextRoot)` by a leaf of tree `nonce`.
    /// @return success True if every call succeeded.
    function executeBatch(Call[] calldata calls, bytes32 nextRoot, bytes calldata sig)
        external
        payable
        returns (bool success)
    {
        (uint64 nonce, uint32 leaf) = _roll(batchDigest(calls, nextRoot), nextRoot, sig);
        if (gasleft() < uint256(nextRoot) & GAS_FLOOR_MASK) revert InsufficientGas();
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

    /// @notice Skip the current hot tree and install a new root, authorised by the recovery key.
    /// @dev The digest contains the nonce, so a recovery signature works once. Nothing else is tracked:
    ///      the recovery key has no counter to lose.
    /// @param newRoot Root of tree `nonce + 1`, left-aligned.
    /// @param sig FORS signature of `recoverDigest(newRoot)`.
    function recover(bytes32 newRoot, bytes calldata sig) external {
        (bytes32 seed,, bytes32 recKey) = _config();
        if (!TSFORS.verify(seed, recKey, recoverDigest(newRoot), sig)) revert BadSignature();

        emit Recovered(_install(newRoot), newRoot);
    }

    /*//////////////////////////////////////////////////////////////
                                 VIEWS
    //////////////////////////////////////////////////////////////*/

    /// @inheritdoc IRollingKeyAccount
    /// @return root Root of hot tree number `nonce`, left-aligned.
    /// @return nonce Transactions accepted so far.
    function keyState() external view returns (bytes32 root, uint64 nonce) {
        uint256 s = _rootAndNonce;
        // forge-lint: disable-next-line(unsafe-typecast)
        return (bytes32(s & ~NONCE_MASK), uint64(s & NONCE_MASK));
    }

    /// @notice Public seed of the key, left-aligned. Part of every hash tweak.
    function pubSeed() external view returns (bytes32 seed) {
        (seed,,) = _config();
    }

    /// @notice Height of each hot tree: a transaction has 2^height one-time keys to choose from.
    function height() external view returns (uint256 h) {
        (, h,) = _config();
    }

    /// @inheritdoc IRollingKeyAccount
    /// @dev The FORS key, left-aligned.
    function recoveryKey() external view returns (bytes32 key) {
        (,, key) = _config();
    }

    /// @inheritdoc IRollingKeyAccount
    function keyScheme() external pure returns (bytes32) {
        return TS_SCHEME_ID;
    }

    /// @inheritdoc IRollingKeyAccount
    /// @dev The leaves of one hot tree.
    function signaturesPerKey() external view returns (uint256 count) {
        (, uint256 h,) = _config();
        return 1 << h;
    }

    /// @inheritdoc IRollingKeyAccount
    function recoveryScheme() external pure returns (bytes32) {
        return TS_FORS_SCHEME_ID;
    }

    /// @inheritdoc IRollingKeyAccount
    function recoveryBudget() external pure returns (uint256) {
        return TS_FORS_SIGS;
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

    /// @notice Digest the recovery key signs for `recover`.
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
    /// @return recKey FORS recovery key, left-aligned.
    function _config() internal view virtual returns (bytes32 seed, uint256 hotHeight, bytes32 recKey) {
        return (_pubSeed, _height, _recoveryKey);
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
        (bytes32 seed, uint256 hotHeight,) = _config();
        // A public seed is sized for 2^TS_LOG_LIFETIME one-time keys. Transactions are grouped into epochs
        // of that many leaves; each epoch has its own seed and counts its trees from zero.
        uint256 treesPerEpochLog = TS_LOG_LIFETIME - hotHeight;
        uint256 tree = nonce & ((1 << treesPerEpochLog) - 1);
        (ok, leaf) = TSXMSS.verify(_epochSeed(seed, nonce >> treesPerEpochLog), hotHeight, bytes32(s), d, sig);
        // The root already binds the tree index (it is hashed into every node), so the second condition
        // cannot fail for a root that was built for this tree. It is kept as an explicit invariant: the
        // leaf must be one of the 2^height leaves of the tree this transaction number maps to, which also
        // keeps every hot leaf below 2^TS_LOG_LIFETIME.
        ok = ok && leaf >> hotHeight == tree;
        // Written out here and in `_install`: a shared helper costs 47 gas on every transaction.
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

    /// @dev Replace the key in force and count the transaction, with no signature check of its own.
    /// @return nonce The transaction number that was current.
    function _install(bytes32 root) internal returns (uint64 nonce) {
        // The nonce never exceeds 2^64 in any lifetime; the slot gives it at least 48 bits.
        // forge-lint: disable-next-line(unsafe-typecast)
        nonce = uint64(_rootAndNonce & NONCE_MASK);
        _rootAndNonce = (uint256(root) & ~NONCE_MASK) | (uint256(nonce) + 1);
    }

    /// @dev `_tryRoll` that reverts with BadSignature instead of returning false.
    function _roll(bytes32 d, bytes32 nextRoot, bytes calldata sig) private returns (uint64 nonce, uint32 leaf) {
        bool ok;
        (ok, nonce, leaf) = _tryRoll(d, nextRoot, sig);
        if (!ok) revert BadSignature();
    }
}
