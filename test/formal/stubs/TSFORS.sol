// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @notice Stand-in for src/libraries/TSFORS.sol in the `formal` build profile only. See stubs/TSXMSS.sol.
library TSFORS {
    /// Slot of the answer: bit 0 = accept. The next three slots record the question.
    uint256 internal constant ORACLE = uint256(keccak256("formal.oracle.recovery"));

    function verify(bytes32 pubSeed, bytes32 key, bytes32 msgHash, bytes calldata) internal returns (bool ok) {
        uint256 slot = ORACLE;
        assembly {
            ok := and(sload(slot), 1)
            sstore(add(slot, 1), pubSeed)
            sstore(add(slot, 2), key)
            sstore(add(slot, 3), msgHash)
        }
    }
}
