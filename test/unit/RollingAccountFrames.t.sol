// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {RollingAccount} from "src/accounts/RollingAccount.sol";
import {RollingAccountFrames} from "src/accounts/RollingAccountFrames.sol";
import {IRollingKeyAccount} from "src/interfaces/IRollingKeyAccount.sol";
import {MockFrameEnv} from "test/utils/MockFrameEnv.sol";
import {SignerTest} from "test/utils/SignerTest.sol";

/// The account's decisions as the sender of a frame transaction (EIP-8141), against a stand-in for the
/// frame opcodes. Whether the real opcodes behave as the stand-in assumes is tested against the executable
/// specification, see frames/README.md.
contract RollingAccountFramesTest is SignerTest {
    uint8 constant H = 2;
    uint256 constant VERIFY = 1;
    uint256 constant SENDER = 2;
    uint256 constant POST_TX = 3;
    bytes32 constant SIG_HASH = keccak256("the signature hash of some frame transaction");

    RollingAccountFrames acct;
    MockFrameEnv env;

    function setUp() public {
        env = new MockFrameEnv();
        acct = new RollingAccountFrames(PS, _tsRoot(H, 0), H, _forsKey(), address(env));
    }

    /// A well-formed everyday transaction as the VERIFY frame sees it: the next frame rolls to `next`.
    function _tx(bytes32 next, bytes memory sig) internal view returns (MockFrameEnv.View memory v) {
        v.sigHash = SIG_HASH;
        v.scope = 3;
        v.mode = SENDER;
        v.target = address(acct);
        v.gasLimit = acct.ROLL_GAS();
        v.data = abi.encodeCall(RollingAccountFrames.roll, (next));
        v.lastMode = SENDER;
        v.framesAfter = 1;
        v.sig = sig;
    }

    function _approved() internal view returns (uint256) {
        return uint256(vm.load(address(acct), env.APPROVED_SLOT()));
    }

    function _hotSig(uint32 leaf) internal returns (bytes memory) {
        return _tsSign(H, leaf, acct.frameDigest(SIG_HASH));
    }

    function test_validate_approves_and_the_roll_frame_installs_the_next_key() public {
        bytes32 next = _tsRoot(H, 1);
        env.set(_tx(next, _hotSig(0)));
        acct.validateFrame();
        assertEq(_approved(), 3 + 1, "approved execution and payment");
        (, uint64 nonce) = acct.keyState();
        assertEq(nonce, 0, "validation itself changes nothing");

        // the SENDER frame: the protocol calls the account as itself
        vm.prank(address(acct));
        acct.roll(next);
        (bytes32 root, uint64 nonceAfter) = acct.keyState();
        assertEq(root, next);
        assertEq(nonceAfter, 1);

        // the same signature is dead: the key it was made for is gone
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.validateFrame();
    }

    function test_three_transactions_in_a_row() public {
        for (uint64 n = 0; n < 3; n++) {
            bytes32 next = _tsRoot(H, n + 1);
            env.set(_tx(next, _hotSig(uint32(n << H))));
            acct.validateFrame();
            vm.prank(address(acct));
            acct.roll(next);
        }
        (, uint64 nonce) = acct.keyState();
        assertEq(nonce, 3);
    }

    function test_validation_writes_nothing_of_its_own() public {
        // A VERIFY frame is a static call. Everything validateFrame does except the approval must be
        // possible in one: checkHot is the part that reads storage and verifies.
        bytes memory sig = _hotSig(0);
        (bool ok, bytes memory ret) =
            address(acct).staticcall(abi.encodeCall(RollingAccountFrames.checkHot, (acct.frameDigest(SIG_HASH), sig)));
        assertTrue(ok && abi.decode(ret, (bool)));
    }

    function test_sponsored_transaction_approves_execution_only() public {
        MockFrameEnv.View memory v = _tx(_tsRoot(H, 1), _hotSig(0));
        v.scope = 2;
        env.set(v);
        acct.validateFrame();
        assertEq(_approved(), 2 + 1);
    }

    function test_rejects_a_bad_signature() public {
        bytes memory sig = _hotSig(0);
        sig[40] ^= 0x01;
        env.set(_tx(_tsRoot(H, 1), sig));
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.validateFrame();
        assertEq(_approved(), 0);
    }

    function test_rejects_a_signature_over_another_transaction() public {
        MockFrameEnv.View memory v = _tx(_tsRoot(H, 1), _hotSig(0));
        v.sigHash = keccak256("another transaction");
        env.set(v);
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.validateFrame();
    }

    function test_rejects_a_key_of_another_tree() public {
        // a valid signature by leaf 4, which belongs to tree 1, while the account is at tree 0
        env.set(_tx(_tsRoot(H, 1), _hotSig(4)));
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.validateFrame();
    }

    /// Every way the frame after validation can fail to be a sure roll.
    function test_requires_a_roll_frame_that_is_certain_to_take_effect() public {
        bytes32 next = _tsRoot(H, 1);
        bytes memory sig = _hotSig(0);
        MockFrameEnv.View memory v;

        v = _tx(next, sig);
        v.mode = 0; // a DEFAULT frame is not called by the account
        _expectNoRoll(v);

        v = _tx(next, sig);
        v.target = address(0xBEEF); // some other contract
        _expectNoRoll(v);

        v = _tx(next, sig);
        v.atomic = true; // a later frame failing would undo the roll
        _expectNoRoll(v);

        v = _tx(next, sig);
        v.gasLimit = acct.ROLL_GAS() - 1; // could run out of gas
        _expectNoRoll(v);

        v = _tx(next, sig);
        v.data = abi.encodeCall(RollingAccount.runBatch, (new RollingAccount.Call[](0))); // not a roll
        _expectNoRoll(v);

        v = _tx(next, sig);
        v.data = abi.encodePacked(RollingAccountFrames.roll.selector); // a roll without a key
        _expectNoRoll(v);

        v = _tx(next, sig);
        v.data = abi.encodeCall(RollingAccountFrames.rollByRecovery, (next)); // the recovery roll, hot key
        _expectNoRoll(v);

        v = _tx(next, sig);
        v.lastMode = POST_TX; // a failing assertion frame would undo every frame
        _expectNoRoll(v);

        assertEq(_approved(), 0);
    }

    function _expectNoRoll(MockFrameEnv.View memory v) internal {
        env.set(v);
        vm.expectRevert(RollingAccountFrames.RollFrameRequired.selector);
        acct.validateFrame();
    }

    function test_refuses_when_execution_approval_is_not_allowed() public {
        MockFrameEnv.View memory v = _tx(_tsRoot(H, 1), _hotSig(0));
        v.scope = 1; // payment only: this account never pays for somebody else's transaction
        env.set(v);
        vm.expectRevert(RollingAccountFrames.ApprovalRefused.selector);
        acct.validateFrame();
    }

    function test_outside_a_frame_transaction_nothing_validates() public {
        env.setNoFrame();
        vm.expectRevert(RollingAccountFrames.NoFrameContext.selector);
        acct.validateFrame();
        vm.expectRevert(RollingAccountFrames.NoFrameContext.selector);
        acct.validateRecoveryFrame();
    }

    function test_only_the_account_rolls() public {
        vm.expectRevert(RollingAccount.OnlySelf.selector);
        acct.roll(keccak256("attacker"));
        vm.expectRevert(RollingAccount.OnlySelf.selector);
        acct.rollByRecovery(keccak256("attacker"));
    }

    function test_recovery_by_frame_transaction() public {
        bytes32 newRoot = _tsRoot(H, 1);
        MockFrameEnv.View memory v = _tx(newRoot, _forsSign(acct.frameRecoverDigest(SIG_HASH)));
        v.data = abi.encodeCall(RollingAccountFrames.rollByRecovery, (newRoot));
        v.framesAfter = 0;
        env.set(v);
        acct.validateRecoveryFrame();
        assertEq(_approved(), 3 + 1);

        vm.expectEmit(true, false, false, true, address(acct));
        emit IRollingKeyAccount.Recovered(0, newRoot);
        vm.prank(address(acct));
        acct.rollByRecovery(newRoot);
        (bytes32 root, uint64 nonce) = acct.keyState();
        assertEq(root, newRoot);
        assertEq(nonce, 1);
    }

    function test_the_recovery_key_can_only_roll() public {
        bytes32 newRoot = _tsRoot(H, 1);
        bytes memory sig = _forsSign(acct.frameRecoverDigest(SIG_HASH));
        MockFrameEnv.View memory v = _tx(newRoot, sig);
        v.data = abi.encodeCall(RollingAccountFrames.rollByRecovery, (newRoot));
        v.framesAfter = 1; // one more frame after the roll: a call the recovery key has no right to make
        env.set(v);
        vm.expectRevert(RollingAccountFrames.RecoveryMustOnlyRoll.selector);
        acct.validateRecoveryFrame();

        // a recovery signature does not validate an everyday transaction, nor the other way round
        v = _tx(newRoot, sig);
        env.set(v);
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.validateFrame();

        v = _tx(newRoot, _hotSig(0));
        v.data = abi.encodeCall(RollingAccountFrames.rollByRecovery, (newRoot));
        v.framesAfter = 0;
        env.set(v);
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.validateRecoveryFrame();
    }

    function test_the_other_paths_of_the_account_still_work() public {
        address to = address(0xBEEF);
        bytes32 next = _tsRoot(H, 1);
        bytes memory sig = _tsSign(H, 0, acct.digest(to, 0, "", next));
        (bool success,) = acct.execute(to, 0, "", next, sig);
        assertTrue(success);
    }

    function test_constructor_requires_a_frame_helper_with_code() public {
        bytes32 root = _tsRoot(H, 0);
        bytes32 rec = _forsKey();
        vm.expectRevert(RollingAccountFrames.InvalidFrameEnv.selector);
        new RollingAccountFrames(PS, root, H, rec, address(0x1234));
    }
}
