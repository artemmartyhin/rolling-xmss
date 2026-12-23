// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {TSXMSS} from "src/libraries/TSXMSS.sol";
import {TS_N_SHIFT} from "src/libraries/TSParams.sol";

/// @title TreeAccount
/// @notice Smart account owned by one TS-XMSS tree at a time, with the chain as the signer's state.
/// @dev The earlier of the two designs in this repository; RollingAccount supersedes it. Kept because it
///      is the shape other projects use, which makes it the fair baseline for comparisons.
///
///      One storage slot: current tree root, next unused leaf, nonce.
///      - Leaves are a monotonic counter, not a bitmap: any leaf >= nextLeaf is accepted and everything
///        below it is burned. Skipping is free, so a re-sign takes the next leaf, and a wallet restored
///        from seed reads nextLeaf here and jumps ahead by a safety margin.
///      - A tree has 2^height one-time keys. The last one is reserved for `rotate`, which installs the
///        root of the next tree. The chain remembers the current root, so signatures never carry upper
///        tree layers.
///      - The nonce is separate from the leaf on purpose: two signatures of the same call made with
///        different leaves must not both execute.
///      - A failed inner call still burns the leaf and the nonce: the signature is public by then.
///
///      Not audited. Not safe against a signer that reuses a leaf for two different messages.
contract TreeAccount {
    /*//////////////////////////////////////////////////////////////
                               CONSTANTS
    //////////////////////////////////////////////////////////////*/

    /// @dev The state slot, from the top: root (N bytes) | nextLeaf (32 bits) | nonce (the rest).
    ///      The nonce gets 64 bits at N = 16 and 16 bits at N = 26; N above 28 does not fit.
    uint256 private constant NONCE_BITS = TS_N_SHIFT - 32;
    uint256 private constant NONCE_MASK = (1 << NONCE_BITS) - 1;
    uint256 private constant ROOT_MASK = ~((1 << TS_N_SHIFT) - 1);

    /// @dev Domain tags: an `execute` signature can never be used as a `rotate` signature or vice versa.
    bytes32 private constant EXEC_TAG = keccak256("TreeAccount.execute");
    bytes32 private constant ROTATE_TAG = keccak256("TreeAccount.rotate");

    /*//////////////////////////////////////////////////////////////
                                STORAGE
    //////////////////////////////////////////////////////////////*/

    /// @notice Public seed of the key, left-aligned. Part of every hash tweak.
    bytes32 public immutable pubSeed;

    /// @notice Height of each tree: 2^height one-time keys, the last reserved for rotation.
    uint256 public immutable height;

    /// @dev 2^height - 1: the position of the reserved leaf inside a tree.
    uint256 private immutable _lastLeafMask;

    /// @dev root | nextLeaf | nonce, see NONCE_BITS.
    uint256 private _packed;

    /*//////////////////////////////////////////////////////////////
                                 EVENTS
    //////////////////////////////////////////////////////////////*/

    /// @notice A signed call was accepted.
    /// @param leaf Global index of the one-time key that signed. It and every lower leaf are burned.
    /// @param to Callee.
    /// @param nonce Nonce the call was signed for.
    /// @param value ETH sent with the call.
    /// @param success Whether the inner call succeeded. Leaf and nonce are consumed either way.
    event Executed(uint32 indexed leaf, address indexed to, uint64 nonce, uint256 value, bool success);

    /// @notice A new tree root was installed.
    /// @param leaf Global index of the one-time key that signed the rotation.
    /// @param newRoot Root now in force.
    /// @param nextLeaf First leaf of the new tree.
    event Rotated(uint32 indexed leaf, bytes32 newRoot, uint32 nextLeaf);

    /*//////////////////////////////////////////////////////////////
                                 ERRORS
    //////////////////////////////////////////////////////////////*/

    /// @notice The signature does not verify against the root in force for the digest being authorised.
    error BadSignature();

    /// @notice The leaf was already used, or skipped by a later one.
    error LeafSpent(uint32 leaf, uint32 nextLeaf);

    /// @notice The last leaf of a tree only signs `rotate`.
    error LeafReservedForRotation(uint32 leaf);

    /// @notice Constructor argument outside the supported range.
    error InvalidHeight();

    /// @notice Leaf indices are 32 bits: there is no tree after this one.
    error LeafSpaceExhausted();

    /// @notice The nonce no longer fits in the bits the configured hash length leaves for it.
    error NonceSpaceExhausted();

    /*//////////////////////////////////////////////////////////////
                              CONSTRUCTOR
    //////////////////////////////////////////////////////////////*/

    /// @param pubSeed_ Public seed, left-aligned (TSXMSS.SEED_LEN bytes are used).
    /// @param root_ Root of tree 0, left-aligned.
    /// @param height_ Height of every tree, 1 to 20.
    constructor(bytes32 pubSeed_, bytes32 root_, uint256 height_) {
        if (height_ == 0 || height_ > 20) revert InvalidHeight();
        pubSeed = pubSeed_;
        height = height_;
        _lastLeafMask = (1 << height_) - 1;
        _store(root_, 0, 0);
    }

    /// @notice Accept plain ETH transfers.
    receive() external payable {}

    /*//////////////////////////////////////////////////////////////
                            STATE-CHANGING
    //////////////////////////////////////////////////////////////*/

    /// @notice Execute a call authorised by a TS-XMSS signature over `digest(to, value, data)`.
    /// @dev Anyone may relay. State is written before the inner call, so the call cannot re-enter with
    ///      the same signature, and leaf and nonce are consumed even if the call fails.
    /// @param to Callee.
    /// @param value ETH to send with the call.
    /// @param data Calldata for the callee.
    /// @param sig Signature by an unspent, non-reserved leaf of the current tree.
    /// @return success Result of the inner call.
    /// @return ret Return data of the inner call.
    // The owner may call any address, including the zero address: `to` is covered by the signature.
    // forge-lint: disable-next-line(missing-zero-check)
    function execute(address to, uint256 value, bytes calldata data, bytes calldata sig)
        external
        payable
        returns (bool success, bytes memory ret)
    {
        (uint32 leaf, uint64 nonce) = _spend(digest(to, value, data), sig);
        // An account exists to make arbitrary calls chosen by its owner: the callee and the value are
        // covered by the signature, and all state is final before the call. The event reports the outcome
        // of the call, so it has to follow it.
        // slither-disable-start low-level-calls,arbitrary-send-eth,missing-zero-check,reentrancy-events
        // forge-lint: disable-next-line(low-level-calls, arbitrary-send-eth, missing-zero-check)
        (success, ret) = to.call{value: value}(data);
        // forge-lint: disable-next-line(reentrancy-events)
        emit Executed(leaf, to, nonce, value, success);
        // slither-disable-end low-level-calls,arbitrary-send-eth,missing-zero-check,reentrancy-events
    }

    /// @notice Install the root of the next tree.
    /// @dev Signed by any unspent leaf of the current tree, in normal operation by the reserved last
    ///      one. Every remaining leaf of the current tree is burned.
    /// @param newRoot Root of the next tree, left-aligned.
    /// @param sig Signature of `rotateDigest(newRoot)`.
    function rotate(bytes32 newRoot, bytes calldata sig) external {
        (bytes32 root, uint32 nextLeaf, uint64 nonce) = state();
        (bool ok, uint32 leaf) = TSXMSS.verify(pubSeed, height, root, rotateDigest(newRoot), sig);
        if (!ok) revert BadSignature();
        if (leaf < nextLeaf) revert LeafSpent(leaf, nextLeaf);

        uint256 firstOfNext = ((uint256(leaf) >> height) + 1) << height;
        if (firstOfNext > type(uint32).max) revert LeafSpaceExhausted();
        // forge-lint: disable-next-line(unsafe-typecast)
        uint32 next = uint32(firstOfNext);
        _store(newRoot, next, nonce + 1);
        emit Rotated(leaf, newRoot, next);
    }

    /*//////////////////////////////////////////////////////////////
                                 VIEWS
    //////////////////////////////////////////////////////////////*/

    /// @notice The key in force and the counters.
    /// @return root Root of the current tree, left-aligned.
    /// @return nextLeaf Smallest leaf index still acceptable.
    /// @return nonce Calls and rotations accepted so far.
    function state() public view returns (bytes32 root, uint32 nextLeaf, uint64 nonce) {
        uint256 p = _packed;
        // Both casts cut a field out of the packed word: the leaf counter is the 32 bits above the nonce,
        // and the nonce was checked against NONCE_MASK and uint64 when it was stored.
        // forge-lint: disable-next-line(unsafe-typecast)
        return (bytes32(p & ROOT_MASK), uint32(p >> NONCE_BITS), uint64(p & NONCE_MASK));
    }

    /// @notice Digest to sign for `execute`.
    /// @dev Bound to the chain, this account and the current nonce.
    /// @param to Callee.
    /// @param value ETH to send with the call.
    /// @param data Calldata for the callee.
    /// @return The 32-byte message to sign.
    function digest(address to, uint256 value, bytes calldata data) public view returns (bytes32) {
        return
            keccak256(
                abi.encode(EXEC_TAG, block.chainid, address(this), _packed & NONCE_MASK, to, value, keccak256(data))
            );
    }

    /// @notice Digest to sign for `rotate`.
    /// @param newRoot Root of the next tree.
    /// @return The 32-byte message to sign.
    function rotateDigest(bytes32 newRoot) public view returns (bytes32) {
        return keccak256(abi.encode(ROTATE_TAG, block.chainid, address(this), _packed & NONCE_MASK, newRoot));
    }

    /*//////////////////////////////////////////////////////////////
                                INTERNAL
    //////////////////////////////////////////////////////////////*/

    /// @dev Check `sig` over `d` against the current tree, then burn the leaf and the nonce.
    /// @return leaf Global index of the one-time key that signed.
    /// @return nonce Nonce the call was signed for.
    function _spend(bytes32 d, bytes calldata sig) private returns (uint32 leaf, uint64 nonce) {
        bytes32 root;
        uint32 nextLeaf;
        (root, nextLeaf, nonce) = state();
        bool ok;
        (ok, leaf) = TSXMSS.verify(pubSeed, height, root, d, sig);
        if (!ok) revert BadSignature();
        if (leaf < nextLeaf) revert LeafSpent(leaf, nextLeaf);
        if (leaf & _lastLeafMask == _lastLeafMask) revert LeafReservedForRotation(leaf);
        _store(root, leaf + 1, nonce + 1);
    }

    /// @dev Pack and store root, leaf counter and nonce in one slot.
    function _store(bytes32 root, uint32 nextLeaf, uint64 nonce) private {
        if (nonce > NONCE_MASK) revert NonceSpaceExhausted();
        _packed = (uint256(root) & ROOT_MASK) | (uint256(nextLeaf) << NONCE_BITS) | uint256(nonce);
    }
}
