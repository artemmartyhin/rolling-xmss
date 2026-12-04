// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {RollingAccount4337} from "src/accounts/RollingAccount4337.sol";
import {RollingAccountFactory} from "src/factory/RollingAccountFactory.sol";
import {PackedUserOperation} from "src/interfaces/IAccount.sol";
import {SignerTest} from "test/utils/SignerTest.sol";
import {Target} from "test/utils/Target.sol";
import {EcdsaAccount} from "test/utils/EcdsaAccount.sol";

/// The part of the ERC-4337 EntryPoint v0.7 these tests use.
interface IEntryPoint {
    function getUserOpHash(PackedUserOperation calldata userOp) external view returns (bytes32);
    function handleOps(PackedUserOperation[] calldata ops, address payable beneficiary) external;
    function getNonce(address sender, uint192 key) external view returns (uint256);
    function balanceOf(address account) external view returns (uint256);
}

/// RollingAccount4337 driven by the real EntryPoint v0.7.
/// The EntryPoint's runtime bytecode is the code deployed on Ethereum mainnet at
/// 0x0000000071727De22E5E9d8BAf0edAc6f37da032 (eth_getCode, saved in test/fixtures), placed at the same
/// address here. Its account-creation helper is not deployed, which is fine: no test uses initCode.
contract EntryPointIntegrationTest is SignerTest {
    IEntryPoint constant EP = IEntryPoint(0x0000000071727De22E5E9d8BAf0edAc6f37da032);
    uint32 constant H = 2;
    uint32 constant RH = 3;
    uint32 constant RBASE = 0x80000000;
    address payable constant BUNDLER = payable(address(0xB0B));

    RollingAccount4337 acct;
    Target target;

    function setUp() public {
        vm.etch(address(EP), vm.parseBytes(vm.trim(vm.readFile("test/fixtures/EntryPoint_v0.7.0.hex"))));
        acct = new RollingAccount4337(PS, _tsRoot(H, 0), H, _tsRootWith(SK_COLD, RH, RBASE >> RH), RH, address(EP));
        target = new Target();
        vm.deal(address(acct), 1 ether);
        vm.deal(BUNDLER, 1 ether);
    }

    function _op(bytes memory callData, uint256 maxFeeGwei) internal view returns (PackedUserOperation memory op) {
        op.sender = address(acct);
        op.nonce = EP.getNonce(address(acct), 0);
        op.callData = callData;
        op.accountGasLimits = bytes32((uint256(1_500_000) << 128) | 300_000); // verification | call, sized for Amsterdam pricing
        op.preVerificationGas = 50_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | (maxFeeGwei * 1 gwei)); // priority | max
    }

    /// Fill the signature field: nextRoot | signature by leaf `k` of tree `n` over the EntryPoint's hash.
    function _sign(PackedUserOperation memory op, uint64 n, uint32 k) internal {
        bytes32 next = _tsRoot(H, n + 1);
        bytes32 d = acct.userOpDigest(EP.getUserOpHash(op), next);
        op.signature = abi.encodePacked(next, _tsSign(H, uint32(n << H) + k, d));
    }

    function _handle(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(BUNDLER, BUNDLER);
        EP.handleOps(ops, BUNDLER);
    }

    function _setCall(uint256 v) internal view returns (bytes memory) {
        return
            abi.encodeCall(
                RollingAccount4337.executeFromEntryPoint, (address(target), 0, abi.encodeCall(Target.set, (v)))
            );
    }

    function test_handle_ops_end_to_end() public {
        PackedUserOperation memory op = _op(_setCall(7), 2);
        _sign(op, 0, 0);
        uint256 before = address(acct).balance;
        _handle(op);
        uint256 gasUsed = _lastTxGas();

        assertEq(target.last(), 7);
        (bytes32 root, uint64 nonce,) = acct.state();
        assertEq(root, _tsRoot(H, 1));
        assertEq(nonce, 1);
        assertEq(EP.getNonce(address(acct), 0), 1);
        assertLt(address(acct).balance, before); // the account paid for itself

        emit log_named_uint("handleOps, first operation of the account (storage call): whole transaction gas", gasUsed);
        emit log_named_uint("user operation signature field bytes", op.signature.length);

        // Steady state: the account's nonce and deposit slots in the EntryPoint already exist, and the
        // inner call is an empty call, so what is measured is the account plus the EntryPoint itself.
        PackedUserOperation memory op2 =
            _op(abi.encodeCall(RollingAccount4337.executeFromEntryPoint, (address(0xBEEF), 0, "")), 2);
        _sign(op2, 1, 0);
        _handle(op2);
        emit log_named_uint("handleOps, later operation with an empty inner call: whole transaction gas", _lastTxGas());
    }

    /// The same flow with an account made by the factory: a 131-byte clone instead of a full contract.
    function test_clone_through_entry_point() public {
        RollingAccountFactory factory = new RollingAccountFactory();
        bytes32 recRoot = _tsRootWith(SK_COLD, RH, RBASE >> RH);
        acct = RollingAccount4337(
            payable(factory.createAccount(PS, _tsRoot(H, 0), uint8(H), recRoot, uint8(RH), address(EP)))
        );
        vm.deal(address(acct), 1 ether);

        PackedUserOperation memory op = _op(_setCall(7), 2);
        _sign(op, 0, 0);
        _handle(op);
        assertEq(target.last(), 7);

        PackedUserOperation memory op2 =
            _op(abi.encodeCall(RollingAccount4337.executeFromEntryPoint, (address(0xBEEF), 0, "")), 2);
        _sign(op2, 1, 0);
        _handle(op2);
        uint256 gasUsed = _lastTxGas();
        (, uint64 nonce,) = acct.state();
        assertEq(nonce, 2);
        emit log_named_uint(
            "handleOps through a clone, later operation, empty inner call: whole transaction gas", gasUsed
        );
    }

    /// Baseline: the same two operations from the smallest possible ECDSA account, through the same
    /// EntryPoint, to see what the post-quantum signature adds.
    function test_gas_ecdsa_baseline() public {
        (address owner, uint256 key) = makeAddrAndKey("ecdsa owner");
        EcdsaAccount e = new EcdsaAccount(owner, address(EP));
        vm.deal(address(e), 1 ether);
        uint256 gasUsed;
        for (uint256 i = 0; i < 2; i++) {
            PackedUserOperation memory op =
                _op(abi.encodeCall(EcdsaAccount.executeFromEntryPoint, (address(0xBEEF), 0, "")), 2);
            op.sender = address(e);
            op.nonce = EP.getNonce(address(e), 0);
            (uint8 v, bytes32 r, bytes32 ss) = vm.sign(key, EP.getUserOpHash(op));
            op.signature = abi.encodePacked(r, ss, v);
            _handle(op);
            gasUsed = _lastTxGas();
        }
        assertEq(EP.getNonce(address(e), 0), 2);
        emit log_named_uint(
            "ECDSA baseline, handleOps, later operation, empty inner call: whole transaction gas", gasUsed
        );
    }

    /// Two operations in a row: the second is signed by the tree the first one installed.
    function test_two_operations_in_sequence() public {
        PackedUserOperation memory a = _op(_setCall(1), 2);
        _sign(a, 0, 0);
        _handle(a);
        PackedUserOperation memory b = _op(_setCall(2), 2);
        _sign(b, 1, 0);
        _handle(b);
        assertEq(target.last(), 2);
        (, uint64 nonce,) = acct.state();
        assertEq(nonce, 2);
    }

    /// A fee bump signed with the next leaf of the same tree lands; the original no longer can.
    function test_fee_bump_through_entry_point() public {
        PackedUserOperation memory a = _op(_setCall(1), 2);
        _sign(a, 0, 0);
        PackedUserOperation memory b = _op(_setCall(1), 3);
        _sign(b, 0, 1);
        _handle(b);
        assertEq(target.last(), 1);

        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = a;
        vm.prank(BUNDLER, BUNDLER);
        vm.expectRevert();
        EP.handleOps(ops, BUNDLER);
    }

    function test_bad_signature_is_rejected_by_entry_point() public {
        PackedUserOperation memory op = _op(_setCall(7), 2);
        _sign(op, 0, 0);
        op.callData = _setCall(8); // changes the hash after signing
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(BUNDLER, BUNDLER);
        vm.expectRevert();
        EP.handleOps(ops, BUNDLER);
        (, uint64 nonce,) = acct.state();
        assertEq(nonce, 0);
    }

    /// The inner call fails: the EntryPoint still charges the account and the key stays rolled.
    function test_failed_inner_call_keeps_the_roll() public {
        bytes memory cd = abi.encodeCall(
            RollingAccount4337.executeFromEntryPoint, (address(target), 0, abi.encodeCall(Target.boom, ()))
        );
        PackedUserOperation memory op = _op(cd, 2);
        _sign(op, 0, 0);
        _handle(op);
        (, uint64 nonce,) = acct.state();
        assertEq(nonce, 1);
        assertEq(EP.getNonce(address(acct), 0), 1);
    }
}
