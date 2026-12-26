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

    /// @dev A call that needs a lot of gas whatever the gas rules: `rounds` hashes, about 200 gas each,
    ///      and no new state.
    function work(uint256 rounds) external {
        bytes32 h;
        for (uint256 i = 0; i < rounds; i++) {
            h = keccak256(abi.encode(h, i));
        }
        last = uint256(h) | 1;
    }
}
