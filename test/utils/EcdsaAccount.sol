// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAccount, PackedUserOperation} from "src/interfaces/IAccount.sol";

/// @title EcdsaAccount
/// @notice The smallest ERC-4337 account owned by an ECDSA key, as a baseline for gas comparisons.
/// @dev Written for this repository's tests, with the same shape as RollingAccount4337: validate, pay the
///      prefund, execute one call. One immutable owner, no storage, so it is a lower bound for an ECDSA
///      account rather than a typical wallet.
contract EcdsaAccount is IAccount {
    address public immutable owner;
    address public immutable entryPoint;

    error OnlyEntryPoint();
    error ExecutionFailed();

    constructor(address owner_, address entryPoint_) {
        owner = owner_;
        entryPoint = entryPoint_;
    }

    receive() external payable {}

    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        returns (uint256)
    {
        if (msg.sender != entryPoint) revert OnlyEntryPoint();
        bytes calldata s = userOp.signature;
        if (s.length != 65) return 1;
        if (ecrecover(userOpHash, uint8(s[64]), bytes32(s[0:32]), bytes32(s[32:64])) != owner) return 1;
        if (missingAccountFunds != 0) {
            assembly ("memory-safe") {
                pop(call(gas(), caller(), missingAccountFunds, 0, 0, 0, 0))
            }
        }
        return 0;
    }

    function executeFromEntryPoint(address to, uint256 value, bytes calldata data) external {
        if (msg.sender != entryPoint) revert OnlyEntryPoint();
        (bool ok,) = to.call{value: value}(data);
        if (!ok) revert ExecutionFailed();
    }
}
