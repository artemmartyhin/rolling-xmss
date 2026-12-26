// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {RollingAccountFrames} from "src/accounts/RollingAccountFrames.sol";
import {IRollingKeyAccount} from "src/interfaces/IRollingKeyAccount.sol";
import {FrameClaims} from "src/libraries/FrameClaims.sol";
import {TS_LOG_LIFETIME, TS_N, TS_SEED_LEN} from "src/libraries/TSParams.sol";
import {TSFORSProofVerifier} from "src/verifiers/TSFORSProofVerifier.sol";
import {TSXMSSProofVerifier} from "src/verifiers/TSXMSSProofVerifier.sol";
import {FramesOnly, IRollingAccountFramesOnly} from "test/utils/FramesOnly.sol";
import {MockFrameEnv} from "test/utils/MockFrameEnv.sol";
import {SignerTest} from "test/utils/SignerTest.sol";

/// RollingAccountFramesOnly (frames/RollingAccountFramesOnly.yul) outside a frame transaction: its
/// constructor, the two roll functions and the claim keys, which must be the keys RollingAccountFrames
/// derives. A local EVM has no frame opcodes, so what its VERIFY frame decides is tested on the executable
/// specification, by the test that also runs RollingAccountFrames: frames/test_rolling_account_frames.py.
contract RollingAccountFramesOnlyTest is SignerTest {
    uint8 constant H = 2;
    /// Any address: the claim key for a verifier that takes the public key does not depend on it.
    address constant PUBLIC_KEY_VERIFIER = address(0x81a6);

    IRollingAccountFramesOnly acct;
    IRollingAccountFramesOnly acctPublicKey;
    RollingAccountFrames solidity;
    bytes32 root;
    bytes32 recoveryClaim;

    function setUp() public {
        // The sizes of the parameter set l1 are written into the Yul source.
        if (TS_N != 16 || TS_SEED_LEN != 16 || TS_LOG_LIFETIME != 20) {
            vm.skip(true);
            return;
        }
        address hot = address(new TSXMSSProofVerifier());
        address cold = address(new TSFORSProofVerifier());
        root = _tsRoot(H, 0);
        bytes32 recoveryKey = _forsKey();
        recoveryClaim = FrameClaims.recoveryKey(PS, recoveryKey);
        acct = FramesOnly.deploy(vm, root, PS, hot, false, cold, recoveryClaim);
        acctPublicKey = FramesOnly.deploy(vm, root, PS, PUBLIC_KEY_VERIFIER, true, cold, recoveryClaim);
        solidity = new RollingAccountFrames(PS, root, H, recoveryKey, address(new MockFrameEnv()), hot, cold);
    }

    /// Slot 0 with `root_` in force at transaction number `nonce`.
    function _slot(bytes16 root_, uint40 nonce) internal pure returns (bytes32) {
        return bytes32(bytes32(root_) | bytes32(uint256(nonce)));
    }

    function test_starts_at_the_first_key() public view {
        (bytes32 r, uint64 nonce) = acct.keyState();
        assertEq(r, bytes32(bytes16(root)));
        assertEq(nonce, 0);
        assertEq(vm.load(address(acct), 0), bytes32(bytes16(root)));
    }

    function test_constructor_takes_exactly_six_words() public {
        assertEq(FramesOnly.create(vm, new bytes(5 * 32)), address(0));
        assertEq(FramesOnly.create(vm, new bytes(7 * 32)), address(0));
        assertTrue(FramesOnly.create(vm, new bytes(6 * 32)) != address(0));
    }

    function test_roll_installs_the_key_and_counts() public {
        bytes32 next = _tsRoot(H, 1);
        vm.prank(address(acct));
        acct.roll(next);
        (bytes32 r, uint64 nonce) = acct.keyState();
        assertEq(r, bytes32(bytes16(next)));
        assertEq(nonce, 1);
    }

    function test_only_the_account_can_roll() public {
        vm.expectRevert();
        acct.roll(keccak256("somebody else's key"));
        vm.expectRevert();
        acct.rollByRecovery(keccak256("somebody else's key"));
        (, uint64 nonce) = acct.keyState();
        assertEq(nonce, 0);
    }

    function test_roll_takes_one_word_and_no_value() public {
        vm.deal(address(acct), 1 ether);
        bytes memory call = abi.encodeCall(IRollingAccountFramesOnly.roll, (keccak256("next")));

        vm.prank(address(acct));
        (bool withValue,) = address(acct).call{value: 1}(call);
        assertFalse(withValue);

        vm.prank(address(acct));
        (bool longer,) = address(acct).call(abi.encodePacked(call, bytes32(0)));
        assertFalse(longer);

        vm.prank(address(acct));
        (bool exact,) = address(acct).call(call);
        assertTrue(exact);
    }

    function test_recovery_roll_logs_Recovered() public {
        vm.store(address(acct), 0, _slot(bytes16(root), 7));
        bytes32 newRoot = _tsRoot(H, 8);
        vm.expectEmit(true, false, false, true, address(acct));
        emit IRollingKeyAccount.Recovered(7, newRoot);
        vm.prank(address(acct));
        acct.rollByRecovery(newRoot);
        (bytes32 r, uint64 nonce) = acct.keyState();
        assertEq(r, bytes32(bytes16(newRoot)));
        assertEq(nonce, 8);
    }

    /// The same key, the same transaction number: the same claim key as the Solidity account, in every
    /// epoch. 2^40 transactions cover 2^22 epochs of 2^18 trees.
    function testFuzz_claim_key_is_that_of_RollingAccountFrames(bytes16 root_, uint40 nonce) public {
        vm.store(address(acct), 0, _slot(root_, nonce));
        vm.store(address(solidity), 0, _slot(root_, nonce));
        assertEq(acct.hotClaimKey(), solidity.hotClaimKey());
    }

    function test_claim_key_changes_seed_at_the_epoch_boundary() public {
        uint40 last = uint40((1 << (TS_LOG_LIFETIME - H)) - 1);
        for (uint40 nonce = last; nonce <= last + 1; nonce++) {
            vm.store(address(acct), 0, _slot(bytes16(root), nonce));
            vm.store(address(solidity), 0, _slot(bytes16(root), nonce));
            assertEq(acct.hotClaimKey(), solidity.hotClaimKey());
        }
    }

    /// For a verifier that takes the public key, the claim key is the key: the 16-byte seed of the epoch,
    /// then the 16-byte root.
    function testFuzz_claim_key_as_a_public_key(bytes16 root_, uint40 nonce) public {
        vm.store(address(acctPublicKey), 0, _slot(root_, nonce));
        uint256 epoch = uint256(nonce) >> (TS_LOG_LIFETIME - H);
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes16 seed = epoch == 0 ? bytes16(PS) : bytes16(keccak256(abi.encodePacked(bytes16(PS), uint32(epoch))));
        assertEq(acctPublicKey.hotClaimKey(), bytes32(abi.encodePacked(seed, root_)));
    }

    function test_recovery_claim_key() public view {
        assertEq(acct.recoveryClaimKey(), recoveryClaim);
        assertEq(acct.recoveryClaimKey(), solidity.recoveryClaimKey());
    }

    /// Outside a frame transaction there is nothing to approve: the frame opcodes do not exist here, and
    /// on a chain that has them they halt outside a frame transaction.
    function test_validation_needs_a_frame_transaction() public {
        vm.expectRevert();
        acct.validateFrame();
        vm.expectRevert();
        acct.validateRecoveryFrame();
    }

    function test_receives_eth_and_refuses_unknown_calls() public {
        (bool paid,) = address(acct).call{value: 1}("");
        assertTrue(paid);
        assertEq(address(acct).balance, 1);
        (bool unknown,) =
            address(acct).call(abi.encodeWithSignature("execute(address,uint256,bytes)", address(1), 0, ""));
        assertFalse(unknown);
    }
}
