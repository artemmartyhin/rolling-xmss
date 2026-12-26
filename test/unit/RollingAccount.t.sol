// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {TSXMSS} from "src/libraries/TSXMSS.sol";
import {TS_MAX_LEAF} from "src/libraries/TSParams.sol";
import {RollingAccount} from "src/accounts/RollingAccount.sol";
import {SignerTest} from "test/utils/SignerTest.sol";
import {Target} from "test/utils/Target.sol";

/// RollingAccount: one tree of 2^H leaves per transaction, next root committed in every transaction.
contract RollingAccountTest is SignerTest {
    uint32 constant H = 2; // 4 leaves per transaction

    RollingAccount acct;
    Target target;

    /// root of hot tree number `tree`
    function _root(uint256 tree) internal returns (bytes32) {
        return _tsRoot(H, tree);
    }

    function _sign(uint32 leaf, bytes32 msgHash) internal returns (bytes memory) {
        return _tsSign(H, leaf, msgHash);
    }

    function _signRecovery(bytes32 msgHash) internal returns (bytes memory) {
        return _forsSign(msgHash);
    }

    function setUp() public {
        acct = new RollingAccount(PS, _root(0), H, _forsKey());
        target = new Target();
        vm.deal(address(acct), 1 ether);
    }

    /// transaction number n, signed with attempt `k` (leaf k of tree n)
    function _exec(uint64 n, uint32 k, uint256 v) internal returns (bool success) {
        bytes memory data = abi.encodeCall(Target.set, (v));
        bytes32 next = _root(n + 1);
        bytes memory sig = _sign(uint32(n << H) + k, acct.digest(address(target), 0, data, next));
        (success,) = acct.execute(address(target), 0, data, next, sig);
    }

    function test_chain_of_transactions() public {
        for (uint64 n = 0; n < 5; n++) {
            assertTrue(_exec(n, uint32(n % 4), 100 + n));
            assertEq(target.last(), 100 + n);
            (bytes32 root, uint64 nonce) = acct.keyState();
            assertEq(nonce, n + 1);
            assertEq(root, _root(n + 1));
        }
    }

    /// Two different messages for the same transaction number, each with its own leaf: exactly one lands.
    function test_replacement_uses_another_leaf_and_only_one_lands() public {
        bytes32 next = _root(1);
        bytes memory d1 = abi.encodeCall(Target.set, (1));
        bytes memory d2 = abi.encodeCall(Target.set, (2));
        bytes memory s1 = _sign(0, acct.digest(address(target), 0, d1, next));
        bytes memory s2 = _sign(1, acct.digest(address(target), 0, d2, next));

        acct.execute(address(target), 0, d2, next, s2);
        assertEq(target.last(), 2);
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.execute(address(target), 0, d1, next, s1);
    }

    /// The landed signature cannot be replayed, and a leaf of a dead tree signs nothing any more.
    function test_old_tree_is_dead() public {
        bytes memory data = abi.encodeCall(Target.set, (1));
        bytes32 next = _root(1);
        bytes memory sig = _sign(0, acct.digest(address(target), 0, data, next));
        acct.execute(address(target), 0, data, next, sig);

        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.execute(address(target), 0, data, next, sig);

        bytes32 next2 = _root(2);
        bytes memory stale = _sign(3, acct.digest(address(target), 0, data, next2)); // unused leaf of tree 0, fresh digest
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.execute(address(target), 0, data, next2, stale);
    }

    /// nextRoot is covered by the signature: a relayer cannot swap in their own key.
    function test_next_root_is_signed() public {
        bytes memory data = abi.encodeCall(Target.set, (1));
        bytes memory sig = _sign(0, acct.digest(address(target), 0, data, _root(1)));
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.execute(address(target), 0, data, bytes32(keccak256("attacker root")), sig);
    }

    function test_failed_call_still_rolls() public {
        bytes memory data = abi.encodeCall(Target.boom, ());
        bytes32 next = _root(1);
        bytes memory sig = _sign(0, acct.digest(address(target), 0, data, next));
        (bool success,) = acct.execute(address(target), 0, data, next, sig);
        assertFalse(success);
        (bytes32 root, uint64 nonce) = acct.keyState();
        assertEq(root, next);
        assertEq(nonce, 1);
        assertTrue(_exec(1, 0, 5));
    }

    function test_replay_other_chain_rejected() public {
        bytes memory data = abi.encodeCall(Target.set, (7));
        bytes32 next = _root(1);
        bytes memory sig = _sign(0, acct.digest(address(target), 0, data, next));
        vm.chainId(999);
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.execute(address(target), 0, data, next, sig);
    }

    /// All four leaves of tree 1 are spent on messages that never land: the recovery key skips to tree 2.
    function test_recovery_skips_a_stuck_tree() public {
        assertTrue(_exec(0, 0, 1));

        bytes32 r2 = _root(2);
        acct.recover(r2, _signRecovery(acct.recoverDigest(r2)));
        (bytes32 root, uint64 nonce) = acct.keyState();
        assertEq(root, r2);
        assertEq(nonce, 2);

        // tree 1 is dead, tree 2 works
        bytes memory data = abi.encodeCall(Target.set, (9));
        bytes32 r3 = _root(3);
        bytes memory stale = _sign(uint32(1 << H), acct.digest(address(target), 0, data, r3));
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.execute(address(target), 0, data, r3, stale);
        assertTrue(_exec(2, 0, 9));
        assertEq(target.last(), 9);
    }

    /// The recovery key keeps no counter. A recovery signature works once because the nonce is in the
    /// digest, and the same key recovers again later with nothing remembered in between.
    function test_recovery_needs_no_state_and_cannot_be_replayed() public {
        bytes32 r1 = _root(1);
        bytes memory sig = _signRecovery(acct.recoverDigest(r1));
        acct.recover(r1, sig);

        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.recover(r1, sig);

        // a recovery signed for one new root does not install another
        bytes32 r2 = _root(2);
        bytes memory forR2 = _signRecovery(acct.recoverDigest(r2));
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.recover(_root(3), forR2);

        acct.recover(r2, forR2);
        (bytes32 root, uint64 nonce) = acct.keyState();
        assertEq(root, r2);
        assertEq(nonce, 2);
    }

    /// A hot key cannot recover and a recovery key cannot execute.
    function test_hot_and_cold_are_separate() public {
        bytes32 r1 = _root(1);
        bytes memory hot = _sign(0, acct.recoverDigest(r1));
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.recover(r1, hot);

        bytes memory data = abi.encodeCall(Target.set, (1));
        bytes memory cold = _signRecovery(acct.digest(address(target), 0, data, r1));
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.execute(address(target), 0, data, r1, cold);
    }

    function _calls(uint256 a, bool secondFails) internal view returns (RollingAccount.Call[] memory c) {
        c = new RollingAccount.Call[](2);
        c[0] = RollingAccount.Call(address(target), 0.1 ether, abi.encodeCall(Target.set, (a)));
        c[1] = secondFails
            ? RollingAccount.Call(address(target), 0, abi.encodeCall(Target.boom, ()))
            : RollingAccount.Call(address(0xBEEF), 0.2 ether, "");
    }

    /// One signature, two calls.
    function test_batch_executes_all_calls() public {
        RollingAccount.Call[] memory c = _calls(5, false);
        bytes32 next = _root(1);
        bool success = acct.executeBatch(c, next, _sign(0, acct.batchDigest(c, next)));
        assertTrue(success);
        assertEq(target.last(), 5);
        assertEq(target.received(), 0.1 ether);
        assertEq(address(0xBEEF).balance, 0.2 ether);
        (bytes32 root, uint64 nonce) = acct.keyState();
        assertEq(root, next);
        assertEq(nonce, 1);
    }

    /// If one call fails, none of them takes effect, and the key still rolls.
    function test_batch_is_atomic_and_still_rolls() public {
        RollingAccount.Call[] memory c = _calls(5, true);
        bytes32 next = _root(1);
        uint256 balance = address(acct).balance;
        bool success = acct.executeBatch(c, next, _sign(0, acct.batchDigest(c, next)));
        assertFalse(success);
        assertEq(target.last(), 0);
        assertEq(target.received(), 0);
        assertEq(address(acct).balance, balance);
        (bytes32 root, uint64 nonce) = acct.keyState();
        assertEq(root, next);
        assertEq(nonce, 1);
        assertTrue(_exec(1, 0, 9));
    }

    function test_run_batch_is_only_for_the_account_itself() public {
        vm.expectRevert(RollingAccount.OnlySelf.selector);
        acct.runBatch(_calls(1, false));
    }

    /// A batch signature does not authorise a different batch.
    function test_batch_signature_binds_the_calls() public {
        RollingAccount.Call[] memory c = _calls(5, false);
        bytes32 next = _root(1);
        bytes memory sig = _sign(0, acct.batchDigest(c, next));
        c[0].value = 0.9 ether;
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.executeBatch(c, next, sig);
    }

    /// The recovery key comes from a different secret. A FORS signature made with the hot secret is a
    /// signature under some other recovery key, not the one the account was created with.
    function test_hot_secret_cannot_recover() public {
        bytes32 r1 = _root(1);
        bytes memory forged = _forsSignWith(SK, acct.recoverDigest(r1));
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.recover(r1, forged);
    }

    /// A seed is sized for 2^TS_LOG_LIFETIME one-time keys. When they are used up the account moves to
    /// the next epoch by itself: a new seed derived from the first one, tree indices from zero again.
    function test_epoch_rollover() public {
        uint256 treesPerEpoch = TS_MAX_LEAF >> H;
        uint256 last = treesPerEpoch - 1; // last transaction number of epoch 0
        (bytes32 sk1, bytes memory seed1) = _epochKeys(1);
        bytes memory data = abi.encodeCall(Target.set, (1));

        // last transaction of epoch 0: signed with the epoch 0 keys, installs tree 0 of epoch 1
        vm.store(address(acct), bytes32(0), bytes32(uint256(_root(last)) | last));
        bytes32 next = bytes32(_signerWith(sk1, "ts-root", seed1, H, 0, 0, false));
        bytes memory sig = _sign(uint32(last << H), acct.digest(address(target), 0, data, next));
        (bool success,) = acct.execute(address(target), 0, data, next, sig);
        assertTrue(success);
        (bytes32 root, uint64 nonce) = acct.keyState();
        assertEq(root, next);
        assertEq(nonce, treesPerEpoch);

        // first transaction of epoch 1: the epoch 0 keys no longer sign, even at the leaf index that matches
        bytes32 next2 = bytes32(_signerWith(sk1, "ts-root", seed1, H, 1, 0, false));
        bytes32 d = acct.digest(address(target), 0, data, next2);
        bytes memory stale = _sign(0, d);
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.execute(address(target), 0, data, next2, stale);

        // the epoch 1 keys do, starting again from leaf 0
        sig = _signerWith(sk1, "ts-sign", seed1, H, 0, d, true);
        (success,) = acct.execute(address(target), 0, data, next2, sig);
        assertTrue(success);
        (root, nonce) = acct.keyState();
        assertEq(root, next2);
        assertEq(nonce, treesPerEpoch + 1);
    }

    function test_constructor_rejects_bad_heights() public {
        vm.expectRevert(RollingAccount.InvalidHeight.selector);
        new RollingAccount(PS, bytes32(0), 9, bytes32(0));
    }

    /// A signature of the right length for the wrong tree height is simply invalid.
    function test_wrong_length_rejected() public {
        bytes memory data = abi.encodeCall(Target.set, (1));
        bytes32 next = _root(1);
        bytes memory sig = _tsSign(H + 1, 0, acct.digest(address(target), 0, data, next));
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.execute(address(target), 0, data, next, sig);
    }

    /// Whoever relays chooses the gas of the transaction, and a call gets at most 63/64 of what is left.
    /// Without the signed floor this relay would pass the signature check, starve the call and spend the
    /// key on it. With the floor it reverts as a whole, and the same signature lands later.
    function test_relayer_cannot_starve_the_call() public {
        bytes memory data = abi.encodeCall(Target.work, (4000)); // needs about 900,000 gas
        bytes32 next = _root(1) | bytes32(uint256(1_000_000));
        bytes memory sig = _sign(0, acct.digest(address(target), 0, data, next));
        bytes memory relay = abi.encodeCall(RollingAccount.execute, (address(target), 0, data, next, sig));

        (bool landed, bytes memory why) = address(acct).call{gas: 600_000}(relay);
        assertFalse(landed);
        assertEq(bytes4(why), RollingAccount.InsufficientGas.selector);
        (, uint64 nonce) = acct.keyState();
        assertEq(nonce, 0);
        assertEq(target.last(), 0);

        (landed, why) = address(acct).call{gas: 3_000_000}(relay);
        assertTrue(landed);
        (bool success,) = abi.decode(why, (bool, bytes));
        assertTrue(success);
        assertTrue(target.last() != 0);
        bytes32 root;
        (root, nonce) = acct.keyState();
        assertEq(nonce, 1);
        assertEq(root, _root(1)); // the floor shares a word with the next root and is not stored with it
    }

    /// The same relay of a call signed without a floor: the key is spent and the call never ran. This is
    /// what the floor is for, and what an owner accepts by signing zero.
    function test_without_a_floor_a_relayer_can_starve_the_call() public {
        bytes memory data = abi.encodeCall(Target.work, (4000));
        bytes32 next = _root(1);
        bytes memory sig = _sign(0, acct.digest(address(target), 0, data, next));
        (bool landed, bytes memory out) = address(acct).call{gas: 600_000}(
            abi.encodeCall(RollingAccount.execute, (address(target), 0, data, next, sig))
        );
        assertTrue(landed);
        (bool success,) = abi.decode(out, (bool, bytes));
        assertFalse(success);
        (, uint64 nonce) = acct.keyState();
        assertEq(nonce, 1);
        assertEq(target.last(), 0);
    }

    /// The floor is under the signature: a relayer cannot lower it.
    function test_gas_floor_is_signed() public {
        bytes memory data = abi.encodeCall(Target.work, (4000));
        bytes32 next = _root(1) | bytes32(uint256(1_000_000));
        bytes memory sig = _sign(0, acct.digest(address(target), 0, data, next));
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.execute(address(target), 0, data, _root(1), sig);
    }

    function test_relayer_cannot_starve_a_batch() public {
        RollingAccount.Call[] memory c = new RollingAccount.Call[](2);
        c[0] = RollingAccount.Call(address(target), 0, abi.encodeCall(Target.work, (2000)));
        c[1] = RollingAccount.Call(address(target), 0, abi.encodeCall(Target.work, (4000)));
        bytes32 next = _root(1) | bytes32(uint256(1_500_000));
        bytes memory sig = _sign(0, acct.batchDigest(c, next));
        bytes memory relay = abi.encodeCall(RollingAccount.executeBatch, (c, next, sig));

        (bool landed, bytes memory why) = address(acct).call{gas: 700_000}(relay);
        assertFalse(landed);
        assertEq(bytes4(why), RollingAccount.InsufficientGas.selector);
        (, uint64 nonce) = acct.keyState();
        assertEq(nonce, 0);

        (landed, why) = address(acct).call{gas: 4_000_000}(relay);
        assertTrue(landed);
        assertTrue(abi.decode(why, (bool)));
        assertTrue(target.last() != 0);
    }

    function test_receives_eth() public {
        uint256 before = address(acct).balance;
        (bool ok,) = address(acct).call{value: 1 wei}("");
        assertTrue(ok);
        assertEq(address(acct).balance, before + 1);
    }

    /// Whole-transaction gas (21000 base and calldata included), empty inner call to a fresh address.
    function test_gas_full_transaction() public {
        address to = address(0xBEEF);
        bytes32 next = _root(1) | bytes32(FLOOR);
        bytes memory sig = _sign(0, acct.digest(to, 0, "", next));
        bytes memory cd = abi.encodeCall(RollingAccount.execute, (to, 0, "", next, sig));
        (bool ok,) = address(acct).call(cd);
        uint256 total = _lastTxGas();
        assertTrue(ok);
        assertEq(sig.length, TSXMSS.SIG_FIXED + TSXMSS.N * H);
        _record("Rolling signature bytes (h=2)", sig.length);
        _record("Rolling execute: whole transaction gas", total);
        _record("Rolling execute: on top of the 21000 base", total - 21000);

        // two empty calls in one batch, to compare with two separate transactions
        RollingAccount.Call[] memory c = new RollingAccount.Call[](2);
        c[0] = RollingAccount.Call(to, 0, "");
        c[1] = RollingAccount.Call(address(0xCAFE), 0, "");
        bytes32 r2 = _root(2) | bytes32(FLOOR);
        sig = _sign(uint32(1 << H), acct.batchDigest(c, r2));
        acct.executeBatch(c, r2, sig);
        _record("Rolling executeBatch, 2 calls: whole transaction gas", _lastTxGas());

        bytes32 r3 = _root(3);
        acct.recover(r3, _signRecovery(acct.recoverDigest(r3)));
        _record("Rolling recover: whole transaction gas", _lastTxGas());
    }
}
