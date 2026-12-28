// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {RollingAccount} from "./RollingAccount.sol";
import {IAccount, PackedUserOperation} from "../interfaces/IAccount.sol";

/// @title RollingAccount4337
/// @notice RollingAccount that can also be driven through an ERC-4337 EntryPoint (v0.7), so that a
///         bundler or a paymaster pays for gas instead of a relayer with ETH of their own.
/// @dev The user operation's `signature` field is `nextRoot (32 bytes) | TS-XMSS signature`. The
///      EntryPoint's user operation hash does not cover that field, so the signed message is
///      `userOpDigest(userOpHash, nextRoot)`: the hash binds the call, the gas fields, the EntryPoint and
///      the chain, and the digest adds the next root.
///
///      The key rolls during validation. Under ERC-4337, state written in validation stays even if the
///      execution phase reverts, which is exactly the rule this account needs: the signature is public
///      once the operation is in a mempool.
///
///      Gas fields are part of the user operation hash, so raising the fee makes a different message and
///      takes another leaf of the current tree. This is what the 2^height leaves are for.
///
///      There is deliberately no ERC-1271 `isValidSignature`. Signing an off-chain message would spend a
///      leaf that no transaction ever burns, and the same leaf would then sign the next operation.
///
///      Not audited. Tested against the EntryPoint v0.7 bytecode in a local EVM and on Sepolia, where two
///      public bundlers accepted and included its operations (docs/TESTNET.md).
contract RollingAccount4337 is RollingAccount, IAccount {
    /// @dev ERC-4337 return value for a signature that does not verify.
    uint256 private constant SIG_VALIDATION_FAILED = 1;

    /// @dev The signature field starts with the next root, padded to one word.
    uint256 private constant ROOT_FIELD = 32;

    /// @dev Domain tag: a user operation signature is never valid for `execute`, a batch or recovery.
    bytes32 private constant USEROP_TAG = keccak256("RollingAccount4337.userOp");

    /// @dev EntryPoint of a directly deployed account. A clone reads its own instead, see `entryPoint`.
    address private immutable _entryPoint;

    /// @notice Only the EntryPoint may call this function.
    error OnlyEntryPoint();

    /// @notice The EntryPoint address is zero.
    error InvalidEntryPoint();

    /// @notice The call made on behalf of a user operation failed.
    /// @param ret Return data of the failed call.
    error ExecutionFailed(bytes ret);

    /// @param pubSeed_ Public seed, left-aligned.
    /// @param root_ Root of hot tree 0, left-aligned.
    /// @param height_ Height of every hot tree, at most MAX_TREE_HEIGHT.
    /// @param recoveryKey_ FORS recovery key, left-aligned.
    /// @param entryPoint_ ERC-4337 EntryPoint (v0.7) allowed to validate and execute user operations.
    constructor(bytes32 pubSeed_, bytes32 root_, uint256 height_, bytes32 recoveryKey_, address entryPoint_)
        RollingAccount(pubSeed_, root_, height_, recoveryKey_)
    {
        if (entryPoint_ == address(0)) revert InvalidEntryPoint();
        _entryPoint = entryPoint_;
    }

    modifier onlyEntryPoint() {
        _onlyEntryPoint();
        _;
    }

    /// @inheritdoc IAccount
    /// @dev Returns 1 and leaves the key alone if the signature is malformed or invalid. On success the
    ///      key has rolled to the root carried in the signature field.
    ///
    ///      The prefund is paid in both cases, as the reference accounts do. A bundler estimates gas
    ///      with a placeholder signature, and the EntryPoint checks the prefund before it looks at the
    ///      result of validation: an account that keeps its prefund on a wrong signature cannot be
    ///      estimated at all ("AA21 didn't pay prefund"). Nothing is given away by paying: only the
    ///      EntryPoint can call this function, the payment becomes the account's own deposit there, and
    ///      on chain the EntryPoint reverts the whole bundle for a signature that does not verify.
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        onlyEntryPoint
        returns (uint256 validationData)
    {
        bytes calldata s = userOp.signature;
        if (s.length < ROOT_FIELD) return _payPrefundAndFail(missingAccountFunds);
        bytes32 nextRoot = bytes32(s[:ROOT_FIELD]);
        (bool ok,,) = _tryRoll(userOpDigest(userOpHash, nextRoot), nextRoot, s[ROOT_FIELD:]);
        if (!ok) return _payPrefundAndFail(missingAccountFunds);

        if (missingAccountFunds != 0) {
            // The EntryPoint checks its own balance for this account afterwards, so the result of the
            // transfer is deliberately ignored, as in the reference accounts.
            assembly ("memory-safe") {
                pop(call(gas(), caller(), missingAccountFunds, 0, 0, 0, 0))
            }
        }
        return 0;
    }

    /// @dev The prefund of an operation whose signature did not verify. Kept apart from the payment
    ///      in `validateUserOp` so that the path of a valid operation is the code it was without it.
    function _payPrefundAndFail(uint256 missingAccountFunds) private returns (uint256) {
        if (missingAccountFunds != 0) {
            assembly ("memory-safe") {
                pop(call(gas(), caller(), missingAccountFunds, 0, 0, 0, 0))
            }
        }
        return SIG_VALIDATION_FAILED;
    }

    /// @notice Make the call of a validated user operation.
    /// @dev The user operation's `callData` targets this function. Reverts if the call fails, which the
    ///      EntryPoint reports without undoing the key roll done in validation.
    /// @param to Callee.
    /// @param value ETH to send with the call.
    /// @param data Calldata for the callee.
    // The owner may call any address, including the zero address: `to` is covered by the signature.
    // forge-lint: disable-next-line(missing-zero-check)
    function executeFromEntryPoint(address to, uint256 value, bytes calldata data) external onlyEntryPoint {
        // The callee and value come from a user operation whose hash the owner signed.
        // slither-disable-start low-level-calls,arbitrary-send-eth,missing-zero-check
        // forge-lint: disable-next-line(low-level-calls, arbitrary-send-eth, missing-zero-check)
        (bool ok, bytes memory ret) = to.call{value: value}(data);
        // slither-disable-end low-level-calls,arbitrary-send-eth,missing-zero-check
        if (!ok) revert ExecutionFailed(ret);
    }

    /// @notice Make the calls of a validated user operation, all or nothing.
    /// @param calls Calls to make, in order.
    function executeBatchFromEntryPoint(Call[] calldata calls) external onlyEntryPoint {
        // The loop of `runBatch`, repeated: sharing it costs 34 gas per batch.
        for (uint256 i = 0; i < calls.length; ++i) {
            // slither-disable-start low-level-calls,arbitrary-send-eth,calls-loop,missing-zero-check
            // forge-lint: disable-next-line(low-level-calls, arbitrary-send-eth, calls-loop, unused-return)
            (bool ok,) = calls[i].to.call{value: calls[i].value}(calls[i].data);
            // slither-disable-end low-level-calls,arbitrary-send-eth,calls-loop,missing-zero-check
            // forge-lint: disable-next-line(require-revert-in-loop)
            if (!ok) revert BatchCallFailed(i);
        }
    }

    /// @notice The EntryPoint this account trusts.
    function entryPoint() public view virtual returns (address) {
        return _entryPoint;
    }

    /// @notice Digest the hot signer signs for a user operation.
    /// @param userOpHash Hash of the user operation as the EntryPoint computes it.
    /// @param nextRoot Root of tree `nonce + 1`, the first 32 bytes of the signature field.
    /// @return The 32-byte message to sign.
    function userOpDigest(bytes32 userOpHash, bytes32 nextRoot) public pure returns (bytes32) {
        return keccak256(abi.encode(USEROP_TAG, userOpHash, nextRoot));
    }

    /// @dev Revert unless the caller is the EntryPoint.
    function _onlyEntryPoint() private view {
        if (msg.sender != entryPoint()) revert OnlyEntryPoint();
    }
}
