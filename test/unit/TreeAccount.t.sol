// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {TSXMSS} from "src/libraries/TSXMSS.sol";
import {TreeAccount} from "src/accounts/TreeAccount.sol";
import {PQAccount} from "src/reference/PQAccount.sol";
import {SignerTest} from "test/utils/SignerTest.sol";
import {Target} from "test/utils/Target.sol";

/// TreeAccount: one tree of 2^H leaves, monotonic leaf counter, explicit rotation.
contract TreeAccountTest is SignerTest {
    uint32 constant H = 4;
    uint32 constant LAST = 15; // reserved leaf of tree 0

    TreeAccount acct;
    Target target;

    function _root(uint32 tree) internal returns (bytes32) {
        return _tsRoot(H, tree);
    }

    function _sign(uint32 leaf, bytes32 msgHash) internal returns (bytes memory) {
        return _tsSign(H, leaf, msgHash);
    }

    function _state() internal view returns (bytes32 root, uint32 nextLeaf, uint64 nonce) {
        return acct.state();
    }

    function setUp() public {
        acct = new TreeAccount(PS, _root(0), H);
        target = new Target();
        vm.deal(address(acct), 1 ether);
    }

    function test_execute() public {
        bytes memory data = abi.encodeCall(Target.set, (42));
        bytes memory sig = _sign(0, acct.digest(address(target), 0.1 ether, data));
        assertEq(sig.length, TSXMSS.SIG_FIXED + TSXMSS.N * H);
        (bool success,) = acct.execute(address(target), 0.1 ether, data, sig);
        assertTrue(success);
        assertEq(target.last(), 42);
        assertEq(target.received(), 0.1 ether);
        (, uint32 nextLeaf, uint64 nonce) = _state();
        assertEq(nextLeaf, 1);
        assertEq(nonce, 1);
    }

    /// Skipping leaves is allowed and burns everything below.
    function test_leaf_skip_and_burn() public {
        bytes memory data = abi.encodeCall(Target.set, (1));
        acct.execute(address(target), 0, data, _sign(5, acct.digest(address(target), 0, data)));
        (, uint32 nextLeaf,) = _state();
        assertEq(nextLeaf, 6);

        // a fresh, valid signature with a burned leaf (same or lower) is rejected
        bytes memory sig5 = _sign(5, acct.digest(address(target), 0, data));
        vm.expectRevert(abi.encodeWithSelector(TreeAccount.LeafSpent.selector, uint32(5), uint32(6)));
        acct.execute(address(target), 0, data, sig5);
        bytes memory sig2 = _sign(2, acct.digest(address(target), 0, data));
        vm.expectRevert(abi.encodeWithSelector(TreeAccount.LeafSpent.selector, uint32(2), uint32(6)));
        acct.execute(address(target), 0, data, sig2);
    }

    /// Fee bump: the same call signed twice with different leaves executes once.
    function test_fee_bump_executes_once() public {
        bytes memory data = abi.encodeCall(Target.set, (9));
        bytes32 d = acct.digest(address(target), 0.1 ether, data);
        bytes memory a = _sign(0, d);
        bytes memory b = _sign(1, d);
        acct.execute(address(target), 0.1 ether, data, b);
        vm.expectRevert(TreeAccount.BadSignature.selector); // nonce moved, digest changed
        acct.execute(address(target), 0.1 ether, data, a);
        assertEq(target.received(), 0.1 ether);
    }

    /// A failed inner call burns the leaf and nonce, so the public signature cannot be replayed later.
    function test_failed_call_burns_leaf() public {
        bytes memory data = abi.encodeCall(Target.boom, ());
        bytes memory sig = _sign(0, acct.digest(address(target), 0, data));
        (bool success,) = acct.execute(address(target), 0, data, sig);
        assertFalse(success);
        (, uint32 nextLeaf, uint64 nonce) = _state();
        assertEq(nextLeaf, 1);
        assertEq(nonce, 1);
        vm.expectRevert(TreeAccount.BadSignature.selector);
        acct.execute(address(target), 0, data, sig);
    }

    function test_wrong_digest_rejected() public {
        bytes memory data = abi.encodeCall(Target.set, (7));
        bytes memory sig = _sign(1, keccak256("not the digest"));
        vm.expectRevert(TreeAccount.BadSignature.selector);
        acct.execute(address(target), 0, data, sig);
    }

    function test_replay_other_chain_rejected() public {
        bytes memory data = abi.encodeCall(Target.set, (7));
        bytes memory sig = _sign(2, acct.digest(address(target), 0, data));
        vm.chainId(999);
        vm.expectRevert(TreeAccount.BadSignature.selector);
        acct.execute(address(target), 0, data, sig);
    }

    /// A rotate signature is not an execute signature and vice versa.
    function test_domains_are_separate() public {
        bytes32 r1 = _root(1);
        bytes memory rot = _sign(3, acct.rotateDigest(r1));
        vm.expectRevert(TreeAccount.BadSignature.selector);
        acct.execute(address(uint160(uint256(r1))), 0, "", rot);
    }

    function test_last_leaf_is_reserved() public {
        bytes memory data = abi.encodeCall(Target.set, (7));
        bytes memory sig = _sign(LAST, acct.digest(address(target), 0, data));
        vm.expectRevert(abi.encodeWithSelector(TreeAccount.LeafReservedForRotation.selector, LAST));
        acct.execute(address(target), 0, data, sig);
    }

    /// Full life cycle: spend tree 0, rotate with the reserved leaf, keep going in tree 1, old tree is dead.
    function test_rotate_to_next_tree() public {
        bytes memory data = abi.encodeCall(Target.set, (1));
        acct.execute(address(target), 0, data, _sign(14, acct.digest(address(target), 0, data)));

        bytes32 r1 = _root(1);
        acct.rotate(r1, _sign(LAST, acct.rotateDigest(r1)));
        (bytes32 root, uint32 nextLeaf, uint64 nonce) = _state();
        assertEq(root, r1);
        assertEq(nextLeaf, 16);
        assertEq(nonce, 2);

        data = abi.encodeCall(Target.set, (77));
        acct.execute(address(target), 0, data, _sign(16, acct.digest(address(target), 0, data)));
        assertEq(target.last(), 77);

        // a leaf of the old tree no longer verifies against the new root
        bytes memory old = _sign(LAST, acct.digest(address(target), 0, data));
        vm.expectRevert(TreeAccount.BadSignature.selector);
        acct.execute(address(target), 0, data, old);
    }

    /// Early rotation with a non-reserved leaf burns the rest of the tree.
    function test_early_rotation() public {
        bytes32 r1 = _root(1);
        acct.rotate(r1, _sign(2, acct.rotateDigest(r1)));
        (, uint32 nextLeaf,) = _state();
        assertEq(nextLeaf, 16);
    }

    function test_constructor_rejects_bad_heights() public {
        vm.expectRevert(TreeAccount.InvalidHeight.selector);
        new TreeAccount(PS, bytes32(0), 0);
        vm.expectRevert(TreeAccount.InvalidHeight.selector);
        new TreeAccount(PS, bytes32(0), 21);
    }

    /// Whole-transaction gas, measured as a real transaction (forge isolates every top-level call:
    /// the figure includes the 21000 base and the calldata). The inner call is an empty call to a
    /// fresh address, so what is left is the price of the account itself. Height 10: 1024 signatures per tree.
    function test_gas_full_transaction() public {
        bytes memory ps = _seed();
        TreeAccount a10 = new TreeAccount(PS, bytes32(_signer("ts-root", ps, 10, 0, 0, false)), 10);
        address to = address(0xBEEF);

        bytes memory sig = _signer("ts-sign", ps, 10, 0, a10.digest(to, 0, ""), true);
        bytes memory cd = abi.encodeCall(TreeAccount.execute, (to, 0, "", sig));
        (bool ok,) = address(a10).call(cd);
        uint256 total = _lastTxGas();
        assertTrue(ok);
        emit log_named_uint("TreeAccount signature bytes (h=10)", sig.length);
        emit log_named_uint("TreeAccount execute: calldata gas", _calldataGas(cd));
        emit log_named_uint("TreeAccount execute: whole transaction gas", total);
        emit log_named_uint("TreeAccount execute: on top of the 21000 base", total - 21000);

        bytes32 r1 = bytes32(_signer("ts-root", ps, 10, 1, 0, false));
        sig = _signer("ts-sign", ps, 10, 1023, a10.rotateDigest(r1), true);
        a10.rotate(r1, sig);
        emit log_named_uint("TreeAccount rotate: whole transaction gas", _lastTxGas());

        // the reference account (WOTS+ with checksum chains, 32-byte hashes, Solidity loops), same empty call
        bytes memory ps32 = abi.encodePacked(keccak256("test-pub"));
        PQAccount old =
            new PQAccount(keccak256("test-pub"), abi.decode(_signer("root", ps32, 4, 0, 0, false), (bytes32)), 4);
        sig = _signer("sign", ps32, 4, 0, old.digest(to, 0, ""), true);
        cd = abi.encodeCall(PQAccount.execute, (to, 0, "", sig));
        (ok,) = address(old).call(cd);
        assertTrue(ok);
        emit log_named_uint("reference PQAccount signature bytes (h=4)", sig.length);
        emit log_named_uint("reference PQAccount execute: whole transaction gas", _lastTxGas());
    }
}
