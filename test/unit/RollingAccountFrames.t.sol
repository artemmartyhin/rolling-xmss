// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {RollingAccount} from "src/accounts/RollingAccount.sol";
import {RollingAccountFrames} from "src/accounts/RollingAccountFrames.sol";
import {IRollingKeyAccount} from "src/interfaces/IRollingKeyAccount.sol";
import {FrameClaims} from "src/libraries/FrameClaims.sol";
import {TS_FORS_SIG, TS_N, TS_SEED_LEN} from "src/libraries/TSParams.sol";
import {TSXMSS} from "src/libraries/TSXMSS.sol";
import {TSFORSProofVerifier} from "src/verifiers/TSFORSProofVerifier.sol";
import {TSXMSSProofVerifier} from "src/verifiers/TSXMSSProofVerifier.sol";
import {MockFrameEnv} from "test/utils/MockFrameEnv.sol";
import {SignerTest} from "test/utils/SignerTest.sol";

/// The account's decisions as the sender of a frame transaction (EIP-8141), against a stand-in for the
/// frame opcodes, and the two proof verifiers called directly. Whether the real opcodes behave as the
/// stand-in assumes is tested against the executable specification, see frames/README.md.
contract RollingAccountFramesTest is SignerTest {
    uint8 constant H = 2;
    uint256 constant VERIFY = 1;
    uint256 constant SENDER = 2;
    uint256 constant ASSERT = 4;
    bytes32 constant SIG_HASH = keccak256("the signature hash of some frame transaction");

    RollingAccountFrames acct;
    MockFrameEnv env;
    TSXMSSProofVerifier hot;
    TSFORSProofVerifier cold;

    function setUp() public {
        env = new MockFrameEnv();
        hot = new TSXMSSProofVerifier();
        cold = new TSFORSProofVerifier();
        acct = new RollingAccountFrames(PS, _tsRoot(H, 0), H, _forsKey(), address(env), address(hot), address(cold));
    }

    /// The first `n` bytes of a left-aligned value.
    function _cut(bytes32 word, uint256 n) internal pure returns (bytes memory b) {
        b = new bytes(n);
        for (uint256 i = 0; i < n; i++) {
            b[i] = word[i];
        }
    }

    /// Proof of a hot claim: the tree's public values, then a signature by `leaf` over SIG_HASH.
    function _hotProof(uint256 tree, uint32 leaf) internal returns (bytes memory) {
        return abi.encodePacked(_seed(), _cut(_tsRoot(H, tree), TS_N), _tsSign(H, leaf, acct.frameDigest(SIG_HASH)));
    }

    function _coldProof() internal returns (bytes memory) {
        return abi.encodePacked(_seed(), _cut(_forsKey(), TS_N), _forsSign(acct.frameRecoverDigest(SIG_HASH)));
    }

    /// A well-formed everyday transaction as the VERIFY frame sees it: a proof of the key in force, and a
    /// next frame that rolls to `next`.
    function _tx(bytes32 next, bytes memory proof) internal view returns (MockFrameEnv.View memory v) {
        v.sigHash = SIG_HASH;
        v.verifier = address(hot);
        v.key = acct.hotClaimKey();
        v.proof = proof;
        v.scope = 3;
        v.mode = SENDER;
        v.target = address(acct);
        v.gasLimit = acct.ROLL_GAS();
        v.data = abi.encodeCall(RollingAccountFrames.roll, (next));
        v.lastMode = SENDER;
        v.framesAfter = 1;
    }

    /// A well-formed recovery transaction: a proof of the recovery key, and a last frame that rolls.
    function _recoveryTx(bytes32 newRoot, bytes memory proof) internal view returns (MockFrameEnv.View memory v) {
        v = _tx(newRoot, proof);
        v.verifier = address(cold);
        v.key = acct.recoveryClaimKey();
        v.data = abi.encodeCall(RollingAccountFrames.rollByRecovery, (newRoot));
        v.framesAfter = 0;
    }

    function _approved() internal view returns (uint256) {
        return uint256(vm.load(address(acct), env.APPROVED_SLOT()));
    }

    /*//////////////////////////////////////////////////////////////
                          EVERYDAY TRANSACTIONS
    //////////////////////////////////////////////////////////////*/

    function test_validate_approves_and_the_roll_frame_installs_the_next_key() public {
        bytes32 next = _tsRoot(H, 1);
        env.set(_tx(next, _hotProof(0, 0)));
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

        // the same proof is dead: it proves the old key, and the account now asks for the new one
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.validateFrame();
    }

    function test_three_transactions_in_a_row() public {
        for (uint64 n = 0; n < 3; n++) {
            bytes32 next = _tsRoot(H, n + 1);
            env.set(_tx(next, _hotProof(n, uint32(n << H))));
            acct.validateFrame();
            vm.prank(address(acct));
            acct.roll(next);
        }
        (, uint64 nonce) = acct.keyState();
        assertEq(nonce, 3);
    }

    function test_validation_is_a_static_call_until_the_approval() public {
        // A VERIFY frame is a static call. The claim key is all the account computes before it approves.
        (bool ok, bytes memory ret) = address(acct).staticcall(abi.encodeCall(RollingAccountFrames.hotClaimKey, ()));
        assertTrue(ok);
        assertEq(abi.decode(ret, (bytes32)), FrameClaims.hotKey(PS, _tsRoot(H, 0), H, 0));
    }

    function test_sponsored_transaction_approves_execution_only() public {
        MockFrameEnv.View memory v = _tx(_tsRoot(H, 1), _hotProof(0, 0));
        v.scope = 2;
        env.set(v);
        acct.validateFrame();
        assertEq(_approved(), 2 + 1);
    }

    function test_rejects_a_bad_signature() public {
        bytes memory proof = _hotProof(0, 0);
        proof[TS_SEED_LEN + TS_N + 40] ^= 0x01;
        env.set(_tx(_tsRoot(H, 1), proof));
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.validateFrame();
        assertEq(_approved(), 0);
    }

    function test_rejects_a_signature_over_another_transaction() public {
        MockFrameEnv.View memory v = _tx(_tsRoot(H, 1), _hotProof(0, 0));
        v.sigHash = keccak256("another transaction");
        env.set(v);
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.validateFrame();
    }

    function test_rejects_a_key_of_another_tree() public {
        // a proof that holds, by leaf 4 under tree 1, while the account is at tree 0
        MockFrameEnv.View memory v = _tx(_tsRoot(H, 1), _hotProof(1, 4));
        v.key = FrameClaims.hotKey(PS, _tsRoot(H, 1), H, 1);
        env.set(v);
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.validateFrame();
    }

    function test_rejects_a_claim_under_another_verifier() public {
        // the key in force, "proved" by a verifier that accepts everything
        MockFrameEnv.View memory v = _tx(_tsRoot(H, 1), "");
        v.verifier = address(new AcceptAll());
        env.set(v);
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.validateFrame();
    }

    /// Every way the frame after validation can fail to be a sure roll.
    function test_requires_a_roll_frame_that_is_certain_to_take_effect() public {
        bytes32 next = _tsRoot(H, 1);
        bytes memory proof = _hotProof(0, 0);
        MockFrameEnv.View memory v;

        v = _tx(next, proof);
        v.mode = 0; // a DEFAULT frame is not called by the account
        _expectNoRoll(v);

        v = _tx(next, proof);
        v.target = address(0xBEEF); // some other contract
        _expectNoRoll(v);

        v = _tx(next, proof);
        v.atomic = true; // a later frame failing would undo the roll
        _expectNoRoll(v);

        v = _tx(next, proof);
        v.gasLimit = acct.ROLL_GAS() - 1; // could run out of gas
        _expectNoRoll(v);

        v = _tx(next, proof);
        v.value = 1; // roll takes no value: the frame would revert
        _expectNoRoll(v);

        v = _tx(next, proof);
        v.data = abi.encodeCall(RollingAccount.runBatch, (new RollingAccount.Call[](0))); // not a roll
        _expectNoRoll(v);

        v = _tx(next, proof);
        v.data = abi.encodePacked(RollingAccountFrames.roll.selector); // a roll without a key
        _expectNoRoll(v);

        v = _tx(next, proof);
        v.data = abi.encodeCall(RollingAccountFrames.rollByRecovery, (next)); // the recovery roll, hot key
        _expectNoRoll(v);

        v = _tx(next, proof);
        v.lastMode = ASSERT; // a failing assertion frame would undo every frame after the approval
        _expectNoRoll(v);

        assertEq(_approved(), 0);
    }

    function _expectNoRoll(MockFrameEnv.View memory v) internal {
        env.set(v);
        vm.expectRevert(RollingAccountFrames.RollFrameRequired.selector);
        acct.validateFrame();
    }

    function test_a_roll_frame_with_value_would_fail() public {
        // why the VERIFY frame refuses value on the roll frame: the call reverts and the key stays
        vm.deal(address(acct), 1);
        vm.prank(address(acct));
        (bool ok,) = address(acct).call{value: 1}(abi.encodeCall(RollingAccountFrames.roll, (_tsRoot(H, 1))));
        assertFalse(ok);
    }

    function test_refuses_when_execution_approval_is_not_allowed() public {
        MockFrameEnv.View memory v = _tx(_tsRoot(H, 1), _hotProof(0, 0));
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

    /*//////////////////////////////////////////////////////////////
                                RECOVERY
    //////////////////////////////////////////////////////////////*/

    function test_recovery_by_frame_transaction() public {
        bytes32 newRoot = _tsRoot(H, 1);
        env.set(_recoveryTx(newRoot, _coldProof()));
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
        bytes memory proof = _coldProof();
        MockFrameEnv.View memory v = _recoveryTx(newRoot, proof);
        v.framesAfter = 1; // one more frame after the roll: a call the recovery key has no right to make
        env.set(v);
        vm.expectRevert(RollingAccountFrames.RecoveryMustOnlyRoll.selector);
        acct.validateRecoveryFrame();

        // a recovery proof does not validate an everyday transaction, nor the other way round
        v = _recoveryTx(newRoot, proof);
        v.data = abi.encodeCall(RollingAccountFrames.roll, (newRoot));
        v.framesAfter = 1;
        env.set(v);
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.validateFrame();

        v = _tx(newRoot, _hotProof(0, 0));
        v.data = abi.encodeCall(RollingAccountFrames.rollByRecovery, (newRoot));
        v.framesAfter = 0;
        env.set(v);
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.validateRecoveryFrame();
    }

    /*//////////////////////////////////////////////////////////////
                           THE PROOF VERIFIERS
    //////////////////////////////////////////////////////////////*/

    function _claim(address verifier, bytes32 key, bytes32 message, bytes memory proof)
        internal
        view
        returns (bool ok)
    {
        (ok,) = verifier.staticcall(abi.encodePacked(key, message, proof));
    }

    function test_hot_verifier_accepts_only_the_claim_that_was_signed() public {
        bytes32 key = acct.hotClaimKey();
        bytes memory proof = _hotProof(0, 1);
        assertTrue(_claim(address(hot), key, SIG_HASH, proof));

        assertFalse(_claim(address(hot), key, keccak256("another message"), proof));
        assertFalse(_claim(address(hot), bytes32(uint256(key) ^ 1), SIG_HASH, proof));
        // the same public values under a key that names another tree or another height
        assertFalse(_claim(address(hot), FrameClaims.hotKey(PS, _tsRoot(H, 0), H, 1), SIG_HASH, proof));
        assertFalse(_claim(address(hot), FrameClaims.hotKey(PS, _tsRoot(H, 0), H + 1, 0), SIG_HASH, proof));
    }

    function test_hot_verifier_rejects_malformed_proofs() public {
        bytes32 key = acct.hotClaimKey();
        bytes memory proof = _hotProof(0, 0);
        assertFalse(_claim(address(hot), key, SIG_HASH, ""));
        assertFalse(_claim(address(hot), key, SIG_HASH, abi.encodePacked(proof, bytes1(0))));

        bytes memory short = new bytes(proof.length - 1);
        for (uint256 i = 0; i < short.length; i++) {
            short[i] = proof[i];
        }
        assertFalse(_claim(address(hot), key, SIG_HASH, short));

        // a byte of the seed, of the root, of the signature
        uint256[3] memory at = [uint256(0), TS_SEED_LEN, TS_SEED_LEN + TS_N + TSXMSS.SIG_FIXED - 1];
        for (uint256 i = 0; i < at.length; i++) {
            proof[at[i]] ^= 0x80;
            assertFalse(_claim(address(hot), key, SIG_HASH, proof));
            proof[at[i]] ^= 0x80;
        }
        assertTrue(_claim(address(hot), key, SIG_HASH, proof));
    }

    function test_hot_verifier_takes_no_everyday_signature_of_the_other_paths() public {
        // a signature made for `execute` is over another digest: it proves no frame claim
        address to = address(0xBEEF);
        bytes32 next = _tsRoot(H, 1);
        bytes32 d = acct.digest(to, 0, "", next);
        bytes memory proof = abi.encodePacked(_seed(), _cut(_tsRoot(H, 0), TS_N), _tsSign(H, 0, d));
        assertFalse(_claim(address(hot), acct.hotClaimKey(), d, proof));
    }

    function test_recovery_verifier_accepts_only_the_claim_that_was_signed() public {
        bytes32 key = acct.recoveryClaimKey();
        bytes memory proof = _coldProof();
        assertEq(proof.length, TS_SEED_LEN + TS_N + TS_FORS_SIG);
        assertTrue(_claim(address(cold), key, SIG_HASH, proof));

        assertFalse(_claim(address(cold), key, keccak256("another message"), proof));
        assertFalse(_claim(address(cold), bytes32(uint256(key) ^ 1), SIG_HASH, proof));
        assertFalse(_claim(address(cold), key, SIG_HASH, ""));
        assertFalse(_claim(address(cold), key, SIG_HASH, abi.encodePacked(proof, bytes1(0))));
        proof[TS_SEED_LEN] ^= 0x80; // a byte of the recovery key
        assertFalse(_claim(address(cold), key, SIG_HASH, proof));
        // the hot verifier does not take a recovery proof, nor the other way round
        proof[TS_SEED_LEN] ^= 0x80;
        assertFalse(_claim(address(hot), key, SIG_HASH, proof));
        assertFalse(_claim(address(cold), acct.hotClaimKey(), SIG_HASH, _hotProof(0, 0)));
    }

    /// Execution gas of each verifier, which a proof frame has to be given: it is charged in full.
    function test_gas_of_the_proof_verifiers() public {
        bytes memory input = abi.encodePacked(acct.hotClaimKey(), SIG_HASH, _hotProof(0, 0));
        uint256 g = gasleft();
        (bool ok,) = address(hot).staticcall(input);
        g -= gasleft();
        assertTrue(ok);
        emit log_named_uint("TS-XMSS proof verifier, call included", g);

        input = abi.encodePacked(acct.recoveryClaimKey(), SIG_HASH, _coldProof());
        g = gasleft();
        (ok,) = address(cold).staticcall(input);
        g -= gasleft();
        assertTrue(ok);
        emit log_named_uint("FORS proof verifier, call included", g);
    }

    /*//////////////////////////////////////////////////////////////
                                 THE REST
    //////////////////////////////////////////////////////////////*/

    function test_the_other_paths_of_the_account_still_work() public {
        address to = address(0xBEEF);
        bytes32 next = _tsRoot(H, 1);
        bytes memory sig = _tsSign(H, 0, acct.digest(to, 0, "", next));
        (bool success,) = acct.execute(to, 0, "", next, sig);
        assertTrue(success);
        assertEq(acct.hotClaimKey(), FrameClaims.hotKey(PS, next, H, 1), "the claim key follows the key");
    }

    function test_constructor_requires_code_at_every_address() public {
        bytes32 root = _tsRoot(H, 0);
        bytes32 rec = _forsKey();
        address none = address(0x1234);
        vm.expectRevert(RollingAccountFrames.InvalidFrameEnv.selector);
        new RollingAccountFrames(PS, root, H, rec, none, address(hot), address(cold));
        vm.expectRevert(RollingAccountFrames.InvalidFrameEnv.selector);
        new RollingAccountFrames(PS, root, H, rec, address(env), none, address(cold));
        vm.expectRevert(RollingAccountFrames.InvalidFrameEnv.selector);
        new RollingAccountFrames(PS, root, H, rec, address(env), address(hot), none);
    }

    function test_views() public view {
        assertEq(acct.frameEnv(), address(env));
        assertEq(acct.hotVerifier(), address(hot));
        assertEq(acct.recoveryVerifier(), address(cold));
    }
}

/// A verifier that accepts every proof.
contract AcceptAll {
    fallback() external {}
}
