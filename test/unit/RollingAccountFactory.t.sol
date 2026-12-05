// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {RollingAccount} from "src/accounts/RollingAccount.sol";
import {RollingAccount4337} from "src/accounts/RollingAccount4337.sol";
import {RollingAccountClone} from "src/accounts/RollingAccountClone.sol";
import {RollingAccountFactory} from "src/factory/RollingAccountFactory.sol";
import {PackedUserOperation} from "src/interfaces/IAccount.sol";
import {TS_FORS_SCHEME_ID, TS_FORS_SIGS, TS_SCHEME_ID} from "src/libraries/TSParams.sol";
import {SignerTest} from "test/utils/SignerTest.sol";
import {Target} from "test/utils/Target.sol";

contract EntryPointStandIn {
    receive() external payable {}
}

/// Accounts made by the factory: ERC-1167 clones that read their parameters from their own code.
contract RollingAccountFactoryTest is SignerTest {
    uint8 constant H = 2;

    RollingAccountFactory factory;
    RollingAccountClone acct;
    Target target;
    address ep;
    bytes32 root0;
    bytes32 recKey;

    function setUp() public {
        ep = address(new EntryPointStandIn());
        factory = new RollingAccountFactory();
        root0 = _tsRoot(H, 0);
        recKey = _forsKey();
        acct = RollingAccountClone(payable(factory.createAccount(PS, root0, H, recKey, ep)));
        target = new Target();
        vm.deal(address(acct), 1 ether);
    }

    function test_clone_is_small_and_knows_its_parameters() public view {
        assertEq(address(acct).code.length, 130);
        assertEq(acct.pubSeed(), PS);
        assertEq(acct.height(), H);
        assertEq(acct.recoveryKey(), recKey);
        assertEq(acct.entryPoint(), ep);
        // what a wallet reads to learn how to sign for this account
        assertEq(acct.keyScheme(), TS_SCHEME_ID);
        assertEq(acct.recoveryScheme(), TS_FORS_SCHEME_ID);
        assertEq(acct.signaturesPerKey(), 4);
        assertEq(acct.recoveryBudget(), TS_FORS_SIGS);
        (bytes32 root, uint64 nonce) = acct.keyState();
        assertEq(root, root0);
        assertEq(nonce, 0);
    }

    function test_address_is_predictable_and_creation_is_idempotent() public {
        assertEq(factory.getAddress(PS, root0, H, recKey, ep), address(acct));
        assertEq(factory.createAccount(PS, root0, H, recKey, ep), address(acct));

        // different parameters, different account; funds can wait at the address before it exists
        bytes32 other = _tsRoot(H, 5);
        address predicted = factory.getAddress(PS, other, H, recKey, ep);
        assertTrue(predicted != address(acct));
        assertEq(predicted.code.length, 0);
        vm.deal(predicted, 1 ether);
        assertEq(factory.createAccount(PS, other, H, recKey, ep), predicted);
        assertEq(predicted.balance, 1 ether);
    }

    function test_execute_through_a_clone() public {
        for (uint64 n = 0; n < 3; n++) {
            bytes memory data = abi.encodeCall(Target.set, (100 + n));
            bytes32 next = _tsRoot(H, n + 1);
            bytes memory sig = _tsSign(H, uint32(n << H), acct.digest(address(target), 0, data, next));
            (bool success,) = acct.execute(address(target), 0, data, next, sig);
            assertTrue(success);
            assertEq(target.last(), 100 + n);
        }
        (, uint64 nonce) = acct.keyState();
        assertEq(nonce, 3);
    }

    function test_recover_through_a_clone() public {
        bytes32 r1 = _tsRoot(H, 1);
        acct.recover(r1, _forsSign(acct.recoverDigest(r1)));
        (bytes32 root, uint64 nonce) = acct.keyState();
        assertEq(root, r1);
        assertEq(nonce, 1);
    }

    function test_user_operation_through_a_clone() public {
        PackedUserOperation memory op;
        op.sender = address(acct);
        op.callData = abi.encodeCall(
            RollingAccount4337.executeFromEntryPoint, (address(target), 0, abi.encodeCall(Target.set, (7)))
        );
        bytes32 h = keccak256(abi.encode(op.sender, op.callData));
        bytes32 next = _tsRoot(H, 1);
        op.signature = abi.encodePacked(next, _tsSign(H, 0, acct.userOpDigest(h, next)));

        vm.expectRevert(RollingAccount4337.OnlyEntryPoint.selector);
        acct.validateUserOp(op, h, 0);

        vm.prank(ep);
        assertEq(acct.validateUserOp(op, h, 0.01 ether), 0);
        assertEq(ep.balance, 0.01 ether);
        vm.prank(ep);
        (bool ok,) = address(acct).call(op.callData);
        assertTrue(ok);
        assertEq(target.last(), 7);
    }

    /// Two accounts made from one implementation do not share anything.
    function test_clones_are_independent() public {
        bytes32 seed2 = keccak256("another seed");
        RollingAccountClone b = RollingAccountClone(payable(factory.createAccount(seed2, root0, H, recKey, ep)));
        assertTrue(address(b) != address(acct));
        assertEq(b.pubSeed(), seed2);

        // a signature for the first account is useless on the second: different seed, different digest
        bytes memory data = abi.encodeCall(Target.set, (1));
        bytes32 next = _tsRoot(H, 1);
        bytes memory sig = _tsSign(H, 0, acct.digest(address(target), 0, data, next));
        vm.expectRevert(RollingAccount.BadSignature.selector);
        b.execute(address(target), 0, data, next, sig);
    }

    function test_initialize_only_once_and_never_on_the_implementation() public {
        vm.expectRevert(RollingAccountClone.AlreadyInitialized.selector);
        acct.initialize(keccak256("attacker root"));

        RollingAccountClone impl = RollingAccountClone(payable(factory.implementation()));
        vm.expectRevert(RollingAccountClone.NotAClone.selector);
        impl.initialize(keccak256("attacker root"));
    }

    function test_factory_rejects_bad_parameters() public {
        vm.expectRevert(RollingAccountFactory.InvalidHeight.selector);
        factory.createAccount(PS, root0, 9, recKey, ep);
        vm.expectRevert(RollingAccountFactory.InvalidEntryPoint.selector);
        factory.createAccount(PS, root0, H, recKey, address(0));
        vm.expectRevert(RollingAccountClone.ZeroRoot.selector);
        factory.createAccount(PS, bytes32(0), H, recKey, ep);
    }

    /// What a clone costs to create and to use, as whole transactions.
    function test_gas_clone() public {
        factory.createAccount(keccak256("gas seed"), root0, H, recKey, ep);
        emit log_named_uint("createAccount (clone): whole transaction gas", _lastTxGas());

        address to = address(0xBEEF);
        bytes32 next = _tsRoot(H, 1);
        bytes memory sig = _tsSign(H, 0, acct.digest(to, 0, "", next));
        (bool ok,) = address(acct).call(abi.encodeCall(RollingAccount.execute, (to, 0, "", next, sig)));
        assertTrue(ok);
        emit log_named_uint("execute through a clone: whole transaction gas", _lastTxGas());
    }
}
