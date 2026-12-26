// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {RollingAccountFrames} from "src/accounts/RollingAccountFrames.sol";
import {FrameClaims} from "src/libraries/FrameClaims.sol";
import {TS_LOG_LIFETIME, TS_N, TS_SEED_LEN} from "src/libraries/TSParams.sol";
import {TSFORSProofVerifier} from "src/verifiers/TSFORSProofVerifier.sol";
import {FramesOnly, IRollingAccountFramesOnly} from "test/utils/FramesOnly.sol";
import {SignerTest} from "test/utils/SignerTest.sol";

/// @title NativeFixture
/// @notice Writes frames/native/fixture.json: an account whose everyday signature is checked by a protocol
///         verifier, for the test that runs it on a patched copy of the executable specification of
///         EIP-8141 (frames/native/test_rolling_account_native.py). EIP-8141 defines no such verifier:
///         the patch next to the test adds one, to measure what the account would be charged.
/// @dev forge script script/NativeFixture.s.sol
///
///      Which account depends on the parameter set in force:
///
///        l1     RollingAccountFramesOnly, built so that its claim key is the public key itself,
///               seed | root in one word
///        s160   RollingAccountFrames as it is. Its public key has 40 bytes and a claim of the devnet
///               holds 32, so the verifier takes the key the account already tests for: the hash of the
///               seed, the root, the height and the tree number
contract NativeFixture is SignerTest {
    address internal constant ENV = 0x00000000000000000000000000000000f7a3E000;
    address internal constant COLD = 0x00000000000000000000000000000000f7a3E002;
    /// The addresses the patch gives the two protocol verifiers. They hold no code.
    address internal constant TSXMSS_VERIFIER = 0x00000000000000000000000000000000000081a6;
    address internal constant TSXMSS160_VERIFIER = 0x00000000000000000000000000000000000081a7;
    uint256 internal constant HEIGHT = 2;

    function run() external {
        bytes memory creation = vm.parseBytes(vm.trim(vm.readFile("frames/FrameEnv.bin")));
        address env;
        assembly {
            env := create(0, add(creation, 32), mload(creation))
        }
        require(env != address(0), "FrameEnv did not deploy");
        vm.etch(ENV, env.code);
        vm.etch(COLD, address(new TSFORSProofVerifier()).code);

        bytes32 root = _tsRoot(HEIGHT, 0);
        bytes32 recoveryKey = _forsKey();
        require(TS_LOG_LIFETIME == 20, "no protocol verifier for this parameter set");

        string memory j = "fixture";
        if (TS_N == 16 && TS_SEED_LEN == 16) {
            IRollingAccountFramesOnly acct =
                FramesOnly.deploy(vm, root, PS, TSXMSS_VERIFIER, true, COLD, FrameClaims.recoveryKey(PS, recoveryKey));
            // the public key: 16 bytes of seed, then the 16 bytes of the root
            require(
                acct.hotClaimKey() == bytes32((uint256(PS) >> 128 << 128) | (uint256(root) >> 128)),
                "the claim key is not the public key"
            );
            vm.serializeString(j, "set", "l1");
            vm.serializeAddress(j, "verifier", TSXMSS_VERIFIER);
            vm.serializeBool(j, "usesFrameEnv", false);
            vm.serializeBytes(j, "accountCode", address(acct).code);
            vm.serializeBytes32(j, "accountSlot0", vm.load(address(acct), bytes32(0)));
            vm.serializeBytes32(j, "claimKey", acct.hotClaimKey());
            vm.serializeUint(j, "rollGas", 50_000);
        } else if (TS_N == 20 && TS_SEED_LEN == 20) {
            // The account's constructor wants code at its verifier. A protocol verifier has none, so a
            // byte stands in for it here; only the account's own code goes into the fixture.
            vm.etch(TSXMSS160_VERIFIER, hex"00");
            RollingAccountFrames acct =
                new RollingAccountFrames(PS, root, HEIGHT, recoveryKey, ENV, TSXMSS160_VERIFIER, COLD);
            vm.serializeString(j, "set", "s160");
            vm.serializeAddress(j, "verifier", TSXMSS160_VERIFIER);
            vm.serializeBool(j, "usesFrameEnv", true);
            vm.serializeBytes(j, "accountCode", address(acct).code);
            vm.serializeBytes32(j, "accountSlot0", vm.load(address(acct), bytes32(0)));
            vm.serializeBytes32(j, "claimKey", acct.hotClaimKey());
            vm.serializeUint(j, "rollGas", acct.ROLL_GAS());
        } else {
            revert("no protocol verifier for this parameter set");
        }

        vm.serializeAddress(j, "frameEnv", ENV);
        vm.serializeBytes(j, "frameEnvCode", ENV.code);
        vm.serializeBytes32(j, "skSeed", SK);
        vm.serializeBytes(j, "pubSeed", _seed());
        vm.serializeUint(j, "height", HEIGHT);
        vm.serializeBytes(j, "validateFrame", abi.encodeCall(RollingAccountFrames.validateFrame, ()));
        string memory out = vm.serializeBytes(j, "rollSelector", abi.encodePacked(RollingAccountFrames.roll.selector));
        vm.writeJson(out, "frames/native/fixture.json");
    }
}
