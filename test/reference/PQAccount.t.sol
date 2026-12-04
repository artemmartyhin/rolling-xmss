// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {PQAccount} from "src/reference/PQAccount.sol";
import {Target} from "test/utils/Target.sol";

/// Reference account. Uses the Rust signer through FFI: build it first (`cd signer && cargo build --release`).
contract PQAccountTest is Test {
    bytes32 constant SK = keccak256("test-sk");
    bytes32 constant PS = keccak256("test-pub");
    uint32 constant H = 4;

    PQAccount acct;
    Target target;

    function _run(string[] memory args) internal returns (bytes memory) {
        return vm.ffi(args);
    }

    function _root() internal returns (bytes32) {
        string[] memory a = new string[](5);
        a[0] = "signer/target/release/signer"; a[1] = "root"; a[2] = vm.toString(SK); a[3] = vm.toString(PS); a[4] = vm.toString(uint256(H));
        return abi.decode(_run(a), (bytes32));
    }

    function _sign(uint32 leaf, bytes32 msgHash) internal returns (bytes memory) {
        string[] memory a = new string[](7);
        a[0] = "signer/target/release/signer"; a[1] = "sign"; a[2] = vm.toString(SK); a[3] = vm.toString(PS);
        a[4] = vm.toString(uint256(H)); a[5] = vm.toString(uint256(leaf)); a[6] = vm.toString(msgHash);
        return _run(a);
    }

    function setUp() public {
        acct = new PQAccount(PS, _root(), H);
        target = new Target();
        vm.deal(address(acct), 1 ether);
    }

    function test_execute_and_nonce() public {
        bytes memory data = abi.encodeCall(Target.set, (42));
        bytes32 d = acct.digest(address(target), 0.1 ether, data);
        bytes memory sig = _sign(0, d);
        acct.execute(address(target), 0.1 ether, data, sig);
        assertEq(target.last(), 42);
        assertEq(target.received(), 0.1 ether);
        assertEq(acct.nonce(), 1);
        assertTrue(acct.isLeafUsed(0));
        assertFalse(acct.isLeafUsed(1));
    }

    /// A one-time key used twice must be rejected even with a fresh, valid signature.
    function test_leaf_reuse_rejected() public {
        bytes memory data = abi.encodeCall(Target.set, (1));
        acct.execute(address(target), 0, data, _sign(3, acct.digest(address(target), 0, data)));
        bytes32 d2 = acct.digest(address(target), 0, data); // nonce moved → new digest, signature itself is valid
        bytes memory sig2 = _sign(3, d2);
        vm.expectRevert(abi.encodeWithSelector(PQAccount.LeafReused.selector, uint32(3)));
        acct.execute(address(target), 0, data, sig2);
    }

    function test_wrong_digest_rejected() public {
        bytes memory data = abi.encodeCall(Target.set, (7));
        bytes memory sig = _sign(1, keccak256("not the digest"));
        vm.expectRevert(PQAccount.BadSignature.selector);
        acct.execute(address(target), 0, data, sig);
    }

    function test_replay_other_chain_rejected() public {
        bytes memory data = abi.encodeCall(Target.set, (7));
        bytes32 d = acct.digest(address(target), 0, data);
        bytes memory sig = _sign(2, d);
        vm.chainId(999);
        vm.expectRevert(PQAccount.BadSignature.selector);
        acct.execute(address(target), 0, data, sig);
    }

    function test_call_failure_bubbles() public {
        bytes memory data = abi.encodeCall(Target.boom, ());
        bytes memory sig = _sign(4, acct.digest(address(target), 0, data));
        vm.expectRevert(PQAccount.CallFailed.selector);
        acct.execute(address(target), 0, data, sig);
    }
}
