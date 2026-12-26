// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";

/// @notice What RollingAccountFramesOnly (frames/RollingAccountFramesOnly.yul) answers to.
interface IRollingAccountFramesOnly {
    function validateFrame() external;
    function validateRecoveryFrame() external;
    function roll(bytes32 nextRoot) external;
    function rollByRecovery(bytes32 newRoot) external;
    function hotClaimKey() external view returns (bytes32);
    function recoveryClaimKey() external view returns (bytes32);
    function keyState() external view returns (bytes32 root, uint64 nonce);
}

/// @title FramesOnly
/// @notice Deploys RollingAccountFramesOnly from its committed creation code, which forge cannot compile:
///         the source uses the frame opcodes of EIP-8141 as raw bytes (tools/build_yul.py builds it).
library FramesOnly {
    string internal constant BIN = "frames/RollingAccountFramesOnly.bin";

    /// @param keyIsPublicKey The form of the everyday claim key, see "Configuration" in the source.
    function deploy(
        Vm vm,
        bytes32 root,
        bytes32 seed,
        address hotVerifier,
        bool keyIsPublicKey,
        address recoveryVerifier,
        bytes32 recoveryClaimKey
    ) internal returns (IRollingAccountFramesOnly) {
        bytes memory args = abi.encode(root, seed, hotVerifier, keyIsPublicKey, recoveryVerifier, recoveryClaimKey);
        return IRollingAccountFramesOnly(create(vm, args));
    }

    /// @dev The creation code with `args` behind it; address(0) if the constructor refuses them.
    function create(Vm vm, bytes memory args) internal returns (address deployed) {
        bytes memory creation = abi.encodePacked(vm.parseBytes(vm.trim(vm.readFile(BIN))), args);
        assembly ("memory-safe") {
            deployed := create(0, add(creation, 32), mload(creation))
        }
    }
}
