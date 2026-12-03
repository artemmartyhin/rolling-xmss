// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {RollingAccount4337} from "./RollingAccount4337.sol";

/// @title RollingAccountClone
/// @notice Implementation behind the cheap per-user accounts made by RollingAccountFactory.
/// @dev Deploying a full account costs millions of gas on networks that price code storage high. A clone
///      is an ERC-1167 minimal proxy with the account's fixed parameters appended to its code:
///
///        runtime code of a clone = ERC-1167 proxy (45 bytes) | pubSeed (32) | recoveryRoot (32)
///                                  | height (1) | recoveryHeight (1) | entryPoint (20)
///
///      Every call is delegated here, and this contract reads the parameters back from the code of the
///      account it runs as. They are part of the code, so they can never change and cost no storage.
///      The only storage a clone has is what RollingAccount keeps: the current root with the nonce, and
///      the recovery counter.
///
///      This contract itself is only a code holder: `initialize` refuses to run on it.
contract RollingAccountClone is RollingAccount4337 {
    /// @dev Where the appended parameters start in a clone's code: right after the ERC-1167 proxy.
    uint256 private constant ARGS_OFFSET = 45;
    /// @dev pubSeed (32) | recoveryRoot (32) | height (1) | recoveryHeight (1) | entryPoint (20)
    uint256 private constant ARGS_LENGTH = 86;

    /// @dev Address of the implementation, to tell a delegated call from a direct one.
    address private immutable _self;

    /// @notice The account already has a root.
    error AlreadyInitialized();

    /// @notice `initialize` was called on the implementation instead of a clone.
    error NotAClone();

    /// @notice A root of zero would leave the account looking uninitialized.
    error ZeroRoot();

    /// @dev The parent's parameters are unused: a clone answers `_config` and `entryPoint` from its code.
    constructor() RollingAccount4337(bytes32(0), bytes32(0), 0, bytes32(0), 0, address(1)) {
        _self = address(this);
    }

    /// @notice Give a freshly made clone its first root.
    /// @dev The factory calls this in the transaction that creates the clone, so nobody can get in
    ///      between. It works once: afterwards the root slot is never zero again.
    /// @param root Root of hot tree 0, left-aligned.
    function initialize(bytes32 root) external {
        if (address(this) == _self) revert NotAClone();
        if (_rootAndNonce != 0 || _recoveryUsed != 0) revert AlreadyInitialized();
        uint256 r = uint256(root) & ~NONCE_MASK;
        if (r == 0) revert ZeroRoot();
        _rootAndNonce = r;
    }

    /// @inheritdoc RollingAccount4337
    function entryPoint() public view override returns (address ep) {
        assembly ("memory-safe") {
            extcodecopy(address(), 0x00, add(ARGS_OFFSET, 66), 20)
            ep := shr(96, mload(0x00))
        }
    }

    /// @dev Read the fixed parameters from the code of the account this call runs as.
    function _config()
        internal
        view
        override
        returns (bytes32 seed, uint256 hotHeight, bytes32 recRoot, uint256 recHeight)
    {
        assembly ("memory-safe") {
            let m := mload(0x40)
            extcodecopy(address(), m, ARGS_OFFSET, ARGS_LENGTH)
            seed := mload(m)
            recRoot := mload(add(m, 32))
            hotHeight := byte(0, mload(add(m, 64)))
            recHeight := byte(1, mload(add(m, 64)))
        }
    }
}
