// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @notice User operation as the ERC-4337 EntryPoint v0.7 passes it to an account.
/// @param sender Account the operation is for.
/// @param nonce EntryPoint nonce (key and sequence).
/// @param initCode Factory and its calldata, if the account is not deployed yet.
/// @param callData Call the EntryPoint makes on the account in the execution phase.
/// @param accountGasLimits Verification gas limit and call gas limit, 16 bytes each.
/// @param preVerificationGas Gas paid to the bundler on top of the measured gas.
/// @param gasFees Priority fee and max fee per gas, 16 bytes each.
/// @param paymasterAndData Paymaster address, its gas limits and its data, if any.
/// @param signature Account-defined. Not covered by the user operation hash.
struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}

/// @title IAccount
/// @notice The account side of ERC-4337 (EntryPoint v0.7).
interface IAccount {
    /// @notice Validate a user operation and pay the EntryPoint what the account owes for it.
    /// @param userOp The operation.
    /// @param userOpHash Hash of the operation, bound to the EntryPoint and the chain.
    /// @param missingAccountFunds Amount the account must send to the EntryPoint.
    /// @return validationData 0 if the signature is valid, 1 if it is not.
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        returns (uint256 validationData);
}
