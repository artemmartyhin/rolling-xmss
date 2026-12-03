// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title Target
/// @notice Callee for account tests: records the last value and the ETH received, or reverts on demand.
contract Target {
    uint256 public last;
    uint256 public received;

    function set(uint256 v) external payable {
        last = v;
        received += msg.value;
    }

    function boom() external pure {
        revert("boom");
    }
}
