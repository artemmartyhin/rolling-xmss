// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {RollingAccountFrames} from "src/accounts/RollingAccountFrames.sol";
import {SignerTest} from "test/utils/SignerTest.sol";

/// @title FramesFixture
/// @notice Writes frames/fixture.json: the runtime code of FrameEnv and of a RollingAccountFrames built
///         with the test keys, for the test that runs them on the executable specification of the
///         EIP-8141 devnet (frames/test_rolling_account_frames.py).
/// @dev forge script script/FramesFixture.s.sol
contract FramesFixture is SignerTest {
    /// Where the specification test places FrameEnv. The account's code holds this address.
    address internal constant ENV = 0x00000000000000000000000000000000f7a3E000;
    uint256 internal constant HEIGHT = 2;

    function run() external {
        bytes memory creation = vm.parseBytes(vm.trim(vm.readFile("frames/FrameEnv.bin")));
        address deployed;
        assembly {
            deployed := create(0, add(creation, 32), mload(creation))
        }
        require(deployed != address(0), "FrameEnv did not deploy");
        vm.etch(ENV, deployed.code);

        RollingAccountFrames acct = new RollingAccountFrames(PS, _tsRoot(HEIGHT, 0), HEIGHT, _forsKey(), ENV);

        string memory j = "fixture";
        vm.serializeAddress(j, "frameEnv", ENV);
        vm.serializeBytes(j, "frameEnvCode", ENV.code);
        vm.serializeBytes(j, "accountCode", address(acct).code);
        vm.serializeBytes32(j, "accountSlot0", vm.load(address(acct), bytes32(0)));
        vm.serializeBytes32(j, "skSeed", SK);
        vm.serializeBytes32(j, "skSeedRecovery", SK_COLD);
        vm.serializeBytes(j, "pubSeed", _seed());
        vm.serializeUint(j, "height", HEIGHT);
        vm.serializeUint(j, "rollGas", acct.ROLL_GAS());
        vm.serializeBytes(j, "validateFrame", abi.encodeCall(RollingAccountFrames.validateFrame, ()));
        vm.serializeBytes(j, "validateRecoveryFrame", abi.encodeCall(RollingAccountFrames.validateRecoveryFrame, ()));
        vm.serializeBytes(j, "rollSelector", abi.encodePacked(RollingAccountFrames.roll.selector));
        vm.serializeBytes(j, "rollByRecoverySelector", abi.encodePacked(RollingAccountFrames.rollByRecovery.selector));
        vm.serializeBytes32(j, "frameTag", keccak256("RollingAccountFrames.frame"));
        string memory out = vm.serializeBytes32(j, "frameRecoverTag", keccak256("RollingAccountFrames.recover"));
        vm.writeJson(out, "frames/fixture.json");
    }
}
