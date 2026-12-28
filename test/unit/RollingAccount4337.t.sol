// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {TSXMSS} from "src/libraries/TSXMSS.sol";
import {RollingAccount} from "src/accounts/RollingAccount.sol";
import {RollingAccount4337} from "src/accounts/RollingAccount4337.sol";
import {PackedUserOperation} from "src/interfaces/IAccount.sol";
import {SignerTest} from "test/utils/SignerTest.sol";
import {Target} from "test/utils/Target.sol";

/// Stand-in for the EntryPoint: a deployed contract that can receive the prefund. The tests call the
/// account from its address. Paying a prefund to an address without code would cost 25,000 gas more than
/// paying a real EntryPoint and distort the measurement.
contract EntryPointStandIn {
    receive() external payable {}
}

/// RollingAccount4337 against a stand-in EntryPoint.
contract RollingAccount4337Test is SignerTest {
    uint32 constant H = 2;
    address EP;

    RollingAccount4337 acct;
    Target target;

    function setUp() public {
        EP = address(new EntryPointStandIn());
        acct = new RollingAccount4337(PS, _tsRoot(H, 0), H, _forsKey(), EP);
        target = new Target();
        vm.deal(address(acct), 1 ether);
    }

    /// A user operation calling `target.set(v)`, with a fee field so that two ops can differ only in fees.
    function _op(uint256 v, uint256 maxFee) internal view returns (PackedUserOperation memory op) {
        op.sender = address(acct);
        op.callData = abi.encodeCall(
            RollingAccount4337.executeFromEntryPoint, (address(target), 0, abi.encodeCall(Target.set, (v)))
        );
        op.gasFees = bytes32(maxFee);
    }

    /// Stand-in for the EntryPoint's hash: any value that commits to the whole operation except the signature.
    function _hash(PackedUserOperation memory op) internal view returns (bytes32) {
        return
            keccak256(abi.encode(op.sender, op.nonce, op.callData, op.accountGasLimits, op.gasFees, EP, block.chainid));
    }

    /// Fill the signature field: nextRoot | signature by leaf `k` of tree `n`.
    function _signOp(PackedUserOperation memory op, uint64 n, uint32 k) internal returns (bytes32 h) {
        h = _hash(op);
        bytes32 next = _tsRoot(H, n + 1);
        op.signature = abi.encodePacked(next, _tsSign(H, uint32(n << H) + k, acct.userOpDigest(h, next)));
    }

    function test_validate_rolls_key_and_pays_prefund() public {
        PackedUserOperation memory op = _op(7, 1 gwei);
        bytes32 h = _signOp(op, 0, 0);
        assertEq(op.signature.length, 32 + TSXMSS.SIG_FIXED + TSXMSS.N * H);

        vm.prank(EP);
        uint256 v = acct.validateUserOp(op, h, 0.01 ether);
        assertEq(v, 0);
        assertEq(EP.balance, 0.01 ether);
        (bytes32 root, uint64 nonce) = acct.keyState();
        assertEq(root, _tsRoot(H, 1));
        assertEq(nonce, 1);

        // execution phase
        vm.prank(EP);
        (bool ok,) = address(acct).call(op.callData);
        assertTrue(ok);
        assertEq(target.last(), 7);
    }

    /// A wrong signature leaves the key alone. The prefund is paid all the same: a bundler estimates gas
    /// with a placeholder signature, and the EntryPoint checks the prefund first.
    function test_invalid_signature_returns_1_keeps_the_key_and_pays_prefund() public {
        PackedUserOperation memory op = _op(7, 1 gwei);
        _signOp(op, 0, 0);
        (bytes32 rootBefore,) = acct.keyState();
        vm.prank(EP);
        assertEq(acct.validateUserOp(op, keccak256("another hash"), 0.01 ether), 1);
        (bytes32 root, uint64 nonce) = acct.keyState();
        assertEq(nonce, 0);
        assertEq(root, rootBefore);
        assertEq(EP.balance, 0.01 ether);

        // a signature field too short to hold a next key, and the placeholder a bundler sends
        op.signature = hex"1234";
        vm.prank(EP);
        assertEq(acct.validateUserOp(op, keccak256("x"), 0.01 ether), 1);
        assertEq(EP.balance, 0.02 ether);

        bytes memory stub = new bytes(32 + TSXMSS.SIG_FIXED + TSXMSS.N * H);
        for (uint256 i = 0; i < stub.length; i++) {
            stub[i] = 0xff;
        }
        op.signature = stub;
        vm.prank(EP);
        assertEq(acct.validateUserOp(op, keccak256("x"), 0.01 ether), 1);
        assertEq(EP.balance, 0.03 ether);
        (root, nonce) = acct.keyState();
        assertEq(nonce, 0);
        assertEq(root, rootBefore);
    }

    /// The next root travels in the signature field, which the user operation hash does not cover.
    /// It is covered by the digest, so a bundler cannot swap it.
    function test_next_root_in_signature_field_is_signed() public {
        PackedUserOperation memory op = _op(7, 1 gwei);
        bytes32 h = _signOp(op, 0, 0);
        bytes memory s = op.signature;
        s[5] = s[5] ^ 0x01;
        op.signature = s;
        vm.prank(EP);
        assertEq(acct.validateUserOp(op, h, 0), 1);
    }

    /// Raising the fee makes a different operation: it takes the next leaf, and only one of the two lands.
    function test_fee_bump_takes_another_leaf() public {
        PackedUserOperation memory a = _op(7, 1 gwei);
        PackedUserOperation memory b = _op(7, 2 gwei);
        bytes32 ha = _signOp(a, 0, 0);
        bytes32 hb = _signOp(b, 0, 1);
        assertTrue(ha != hb);

        vm.prank(EP);
        assertEq(acct.validateUserOp(b, hb, 0), 0);
        vm.prank(EP);
        assertEq(acct.validateUserOp(a, ha, 0), 1);
    }

    function test_constructor_rejects_zero_entry_point() public {
        vm.expectRevert(RollingAccount4337.InvalidEntryPoint.selector);
        new RollingAccount4337(PS, bytes32(0), H, bytes32(0), address(0));
    }

    function test_only_entry_point() public {
        PackedUserOperation memory op = _op(7, 1 gwei);
        bytes32 h = _signOp(op, 0, 0);
        vm.expectRevert(RollingAccount4337.OnlyEntryPoint.selector);
        acct.validateUserOp(op, h, 0);
        vm.expectRevert(RollingAccount4337.OnlyEntryPoint.selector);
        acct.executeFromEntryPoint(address(target), 0, "");
        vm.expectRevert(RollingAccount4337.OnlyEntryPoint.selector);
        acct.executeBatchFromEntryPoint(new RollingAccount.Call[](0));
    }

    function test_failed_execution_reverts_but_key_stays_rolled() public {
        PackedUserOperation memory op = _op(7, 1 gwei);
        op.callData = abi.encodeCall(
            RollingAccount4337.executeFromEntryPoint, (address(target), 0, abi.encodeCall(Target.boom, ()))
        );
        bytes32 h = _signOp(op, 0, 0);
        vm.prank(EP);
        assertEq(acct.validateUserOp(op, h, 0), 0);
        vm.prank(EP);
        (bool ok,) = address(acct).call(op.callData);
        assertFalse(ok);
        (, uint64 nonce) = acct.keyState();
        assertEq(nonce, 1);
    }

    function test_batch_from_entry_point() public {
        RollingAccount.Call[] memory c = new RollingAccount.Call[](2);
        c[0] = RollingAccount.Call(address(target), 0.1 ether, abi.encodeCall(Target.set, (3)));
        c[1] = RollingAccount.Call(address(0xBEEF), 0.2 ether, "");
        vm.prank(EP);
        acct.executeBatchFromEntryPoint(c);
        assertEq(target.last(), 3);
        assertEq(address(0xBEEF).balance, 0.2 ether);

        c[1] = RollingAccount.Call(address(target), 0, abi.encodeCall(Target.boom, ()));
        vm.prank(EP);
        vm.expectRevert(abi.encodeWithSelector(RollingAccount.BatchCallFailed.selector, uint256(1)));
        acct.executeBatchFromEntryPoint(c);
    }

    /// A user operation signature is not valid for the direct path of the base account.
    function test_user_op_signature_is_not_valid_for_execute() public {
        PackedUserOperation memory op = _op(7, 1 gwei);
        bytes32 h = _signOp(op, 0, 0);
        bytes32 next = _tsRoot(H, 1);
        bytes memory raw = _tsSign(H, 0, acct.userOpDigest(h, next));
        vm.expectRevert(RollingAccount.BadSignature.selector);
        acct.execute(address(target), 0, abi.encodeCall(Target.set, (7)), next, raw);
    }

    /// The direct path of the base account still works on the ERC-4337 variant.
    function test_direct_path_still_works() public {
        bytes32 next = _tsRoot(H, 1);
        bytes memory data = abi.encodeCall(Target.set, (11));
        bytes memory sig = _tsSign(H, 1, acct.digest(address(target), 0, data, next));
        (bool success,) = acct.execute(address(target), 0, data, next, sig);
        assertTrue(success);
        assertEq(target.last(), 11);
    }

    /// Gas of validateUserOp with prefund, called by the EntryPoint stand-in.
    function test_gas_validate_user_op() public {
        PackedUserOperation memory op = _op(7, 1 gwei);
        bytes32 h = _signOp(op, 0, 0);
        vm.prank(EP);
        uint256 v = acct.validateUserOp(op, h, 0.01 ether);
        assertEq(v, 0);
        _record("validateUserOp with prefund: whole transaction gas", _lastTxGas());
    }
}
