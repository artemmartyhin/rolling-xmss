// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {RollingAccountFrames} from "src/accounts/RollingAccountFrames.sol";
import {FrameClaims} from "src/libraries/FrameClaims.sol";
import {TSFORSProofVerifier} from "src/verifiers/TSFORSProofVerifier.sol";
import {TS_LOG_LIFETIME, TS_N, TS_SEED_LEN} from "src/libraries/TSParams.sol";
import {TSXMSSProofVerifier} from "src/verifiers/TSXMSSProofVerifier.sol";
import {FramesOnly, IRollingAccountFramesOnly} from "test/utils/FramesOnly.sol";
import {SignerTest} from "test/utils/SignerTest.sol";

/// @title FramesFixture
/// @notice Writes frames/fixture.json: the runtime code of FrameEnv, of the two proof verifiers, and of a
///         RollingAccountFrames and a RollingAccountFramesOnly built with the same test keys, for the test
///         that runs them on the executable specification of EIP-8141
///         (frames/test_rolling_account_frames.py).
/// @dev forge script script/FramesFixture.s.sol
contract FramesFixture is SignerTest {
    /// Where the specification test places the three contracts. The account's code holds these addresses.
    address internal constant ENV = 0x00000000000000000000000000000000f7a3E000;
    address internal constant HOT = 0x00000000000000000000000000000000F7A3E001;
    address internal constant COLD = 0x00000000000000000000000000000000f7a3E002;
    uint256 internal constant HEIGHT = 2;

    function run() external {
        bytes memory creation = vm.parseBytes(vm.trim(vm.readFile("frames/FrameEnv.bin")));
        address deployed;
        assembly {
            deployed := create(0, add(creation, 32), mload(creation))
        }
        require(deployed != address(0), "FrameEnv did not deploy");
        vm.etch(ENV, deployed.code);
        vm.etch(HOT, address(new TSXMSSProofVerifier()).code);
        vm.etch(COLD, address(new TSFORSProofVerifier()).code);

        bytes32 recoveryKey = _forsKey();
        RollingAccountFrames acct =
            new RollingAccountFrames(PS, _tsRoot(HEIGHT, 0), HEIGHT, recoveryKey, ENV, HOT, COLD);

        // The Yul account has the sizes of the parameter set l1 written into it; with another set the
        // fixture carries no code for it.
        bytes memory framesOnly;
        if (TS_N == 16 && TS_SEED_LEN == 16 && TS_LOG_LIFETIME == 20) {
            IRollingAccountFramesOnly only =
                FramesOnly.deploy(vm, _tsRoot(HEIGHT, 0), PS, HOT, false, COLD, acct.recoveryClaimKey());
            require(only.hotClaimKey() == acct.hotClaimKey(), "the two accounts derive different claim keys");
            require(vm.load(address(only), 0) == vm.load(address(acct), 0), "the two accounts start differently");
            framesOnly = address(only).code;
        }

        string memory j = "fixture";
        vm.serializeAddress(j, "frameEnv", ENV);
        vm.serializeBytes(j, "frameEnvCode", ENV.code);
        vm.serializeAddress(j, "hotVerifier", HOT);
        vm.serializeBytes(j, "hotVerifierCode", HOT.code);
        vm.serializeAddress(j, "recoveryVerifier", COLD);
        vm.serializeBytes(j, "recoveryVerifierCode", COLD.code);
        vm.serializeBytes(j, "accountCode", address(acct).code);
        vm.serializeBytes(j, "framesOnlyCode", framesOnly);
        vm.serializeBytes32(j, "accountSlot0", vm.load(address(acct), bytes32(0)));
        vm.serializeBytes32(j, "skSeed", SK);
        vm.serializeBytes32(j, "skSeedRecovery", SK_COLD);
        vm.serializeBytes(j, "pubSeed", _seed());
        vm.serializeBytes32(j, "recoveryKey", recoveryKey);
        vm.serializeBytes32(j, "recoveryClaimKey", acct.recoveryClaimKey());
        vm.serializeUint(j, "height", HEIGHT);
        vm.serializeUint(j, "rollGas", acct.ROLL_GAS());
        vm.serializeBytes(j, "validateFrame", abi.encodeCall(RollingAccountFrames.validateFrame, ()));
        vm.serializeBytes(j, "validateRecoveryFrame", abi.encodeCall(RollingAccountFrames.validateRecoveryFrame, ()));
        vm.serializeBytes(j, "rollSelector", abi.encodePacked(RollingAccountFrames.roll.selector));
        vm.serializeBytes(j, "rollByRecoverySelector", abi.encodePacked(RollingAccountFrames.rollByRecovery.selector));
        vm.serializeBytes32(j, "frameTag", FrameClaims.FRAME_TAG);
        string memory out = vm.serializeBytes32(j, "frameRecoverTag", FrameClaims.FRAME_RECOVER_TAG);
        vm.writeJson(out, "frames/fixture.json");
    }
}
