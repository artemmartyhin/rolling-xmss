// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @notice Stand-in for src/libraries/TSXMSS.sol in the `formal` build profile only.
/// @dev An oracle: it answers what the test stored for it, whatever it is asked, and records what it was
///      asked. Checking the account against every possible answer proves properties of the account's own
///      logic that hold for any signature scheme. It says nothing about the real verifier.
library TSXMSS {
    /// Slot of the answer: bit 0 = accept, bits 8..39 = leaf. The next five slots record the question.
    uint256 internal constant ORACLE = uint256(keccak256("formal.oracle.hot"));

    function verify(bytes32 pubSeed, uint256 height, bytes32 root, bytes32 msgHash, bytes calldata sig)
        internal
        returns (bool ok, uint32 leaf)
    {
        uint256 slot = ORACLE;
        bytes32 sigHash = keccak256(sig);
        assembly {
            let v := sload(slot)
            ok := and(v, 1)
            leaf := and(shr(8, v), 0xffffffff)
            sstore(add(slot, 1), pubSeed)
            sstore(add(slot, 2), height)
            sstore(add(slot, 3), root)
            sstore(add(slot, 4), msgHash)
            sstore(add(slot, 5), sigHash)
        }
    }
}
