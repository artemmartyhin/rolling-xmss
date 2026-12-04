// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {RollingAccountClone} from "../accounts/RollingAccountClone.sol";

/// @title RollingAccountFactory
/// @notice Makes RollingAccount clones: 131 bytes of code per account instead of several kilobytes.
/// @dev An account's address depends only on its parameters and first root, so it is known before the
///      account exists and can receive funds first. `createAccount` returns the existing account if it
///      was already made, which is what an ERC-4337 EntryPoint expects from a factory named in initCode.
contract RollingAccountFactory {
    /// @notice The contract every clone delegates to.
    address public immutable implementation;

    /// @notice An account was created.
    /// @param account Address of the new clone.
    /// @param pubSeed Public seed of its key.
    /// @param root Root of its hot tree 0.
    event AccountCreated(address indexed account, bytes32 pubSeed, bytes32 root);

    /// @notice A height is outside the range the account supports.
    error InvalidHeight();

    /// @notice The EntryPoint address is zero.
    error InvalidEntryPoint();

    /// @notice The clone could not be created.
    error CreateFailed();

    constructor() {
        implementation = address(new RollingAccountClone());
    }

    /// @notice Create the account for these parameters, or return it if it already exists.
    /// @param pubSeed Public seed, left-aligned.
    /// @param root Root of hot tree 0, left-aligned.
    /// @param height Height of every hot tree, at most 8.
    /// @param recoveryRoot Root of the recovery tree, left-aligned.
    /// @param recoveryHeight Height of the recovery tree, at most 16.
    /// @param entryPoint ERC-4337 EntryPoint (v0.7) the account trusts.
    /// @return account The account.
    function createAccount(
        bytes32 pubSeed,
        bytes32 root,
        uint8 height,
        bytes32 recoveryRoot,
        uint8 recoveryHeight,
        address entryPoint
    ) external returns (address account) {
        if (height > 8 || recoveryHeight > 16) revert InvalidHeight();
        if (entryPoint == address(0)) revert InvalidEntryPoint();
        bytes memory code = _creationCode(pubSeed, height, recoveryRoot, recoveryHeight, entryPoint);
        account = _predict(keccak256(code), root);
        if (account.code.length != 0) return account;

        address created;
        assembly ("memory-safe") {
            created := create2(0, add(code, 32), mload(code), root)
        }
        if (created != account) revert CreateFailed();
        // The only thing that ran before this event is the 10-byte loader of the clone, which calls nothing.
        // forge-lint: disable-next-line(reentrancy-events)
        emit AccountCreated(account, pubSeed, root);
        RollingAccountClone(payable(account)).initialize(root);
    }

    /// @notice Address `createAccount` gives for these parameters, whether or not the account exists yet.
    /// @param pubSeed Public seed, left-aligned.
    /// @param root Root of hot tree 0, left-aligned.
    /// @param height Height of every hot tree.
    /// @param recoveryRoot Root of the recovery tree, left-aligned.
    /// @param recoveryHeight Height of the recovery tree.
    /// @param entryPoint ERC-4337 EntryPoint the account trusts.
    /// @return The account's address.
    function getAddress(
        bytes32 pubSeed,
        bytes32 root,
        uint8 height,
        bytes32 recoveryRoot,
        uint8 recoveryHeight,
        address entryPoint
    ) external view returns (address) {
        return _predict(keccak256(_creationCode(pubSeed, height, recoveryRoot, recoveryHeight, entryPoint)), root);
    }

    /// @dev CREATE2 address for creation code with hash `codeHash`, salted with the first root.
    function _predict(bytes32 codeHash, bytes32 salt) private view returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, codeHash)))));
    }

    /// @dev Creation code of a clone: a 10-byte loader that returns the runtime code, then the runtime
    ///      code itself, which is the ERC-1167 minimal proxy (45 bytes) followed by the 86 bytes of
    ///      parameters that RollingAccountClone reads back.
    function _creationCode(
        bytes32 pubSeed,
        uint8 height,
        bytes32 recoveryRoot,
        uint8 recoveryHeight,
        address entryPoint
    ) private view returns (bytes memory) {
        return abi.encodePacked(
            // PUSH2 131, RETURNDATASIZE, DUP2, PUSH1 10, RETURNDATASIZE, CODECOPY, RETURN
            hex"6100833d81600a3d39f3",
            // ERC-1167: copy calldata, DELEGATECALL the implementation, return or revert with its data
            hex"363d3d373d3d3d363d73",
            implementation,
            hex"5af43d82803e903d91602b57fd5bf3",
            pubSeed,
            recoveryRoot,
            height,
            recoveryHeight,
            entryPoint
        );
    }
}
