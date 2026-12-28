// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {RollingAccount} from "src/accounts/RollingAccount.sol";
import {RollingAccount4337} from "src/accounts/RollingAccount4337.sol";
import {PackedUserOperation} from "src/interfaces/IAccount.sol";
import {TS_LOG_LIFETIME, TS_N_SHIFT} from "src/libraries/TSParams.sol";

/// A callee that looks at the account while it is being called.
contract Witness {
    uint64 public seenNonce;
    bytes32 public seenRoot;
    bool public fail;

    function setFail(bool f) external {
        fail = f;
    }

    fallback() external payable {
        (seenRoot, seenNonce) = RollingAccount(payable(msg.sender)).keyState();
        require(!fail, "told to fail");
    }
}

/// @title Symbolic checks of the account's own logic
/// @notice Run with halmos in the `formal` build profile, where the two signature verifiers are oracles
///         (test/formal/stubs). Every `check_` function is explored for ALL values of its arguments: every
///         stored key and transaction number, every answer of the oracle, every callee argument.
///
///             FOUNDRY_PROFILE=formal halmos --forge-build-out out-formal
///
///         What this proves is about RollingAccount and RollingAccount4337 as compiled from the same
///         source the production build uses. It proves nothing about the verifiers themselves: those
///         are covered by vectors, fuzzing and a comparison of three implementations.
contract RollingAccountFormal is Test {
    uint256 internal constant HEIGHT = 2;
    uint256 internal constant NONCE_MASK = (1 << TS_N_SHIFT) - 1;
    /// The low bits of the word with the next root: the gas floor of a direct call.
    uint256 internal constant GAS_FLOOR_MASK = 0xffffffff;
    uint256 internal constant TREE_MASK = (1 << (TS_LOG_LIFETIME - HEIGHT)) - 1;
    uint256 internal constant HOT = uint256(keccak256("formal.oracle.hot"));
    uint256 internal constant REC = uint256(keccak256("formal.oracle.recovery"));
    address internal constant EP = address(0xE9);
    bytes32 internal constant SEED = bytes32(uint256(0xA1) << 248);
    bytes32 internal constant RECOVERY_KEY = bytes32(uint256(0xB2) << 248);

    RollingAccount4337 internal acct;
    Witness internal witness;

    function setUp() public {
        acct = new RollingAccount4337(SEED, bytes32(uint256(0xC3) << 248), HEIGHT, RECOVERY_KEY, EP);
        witness = new Witness();
        vm.deal(address(acct), 10 ether);
    }

    /*//////////////////////////////////////////////////////////////
                                HELPERS
    //////////////////////////////////////////////////////////////*/

    /// Put the account in an arbitrary state and fix the oracles' answers.
    function _given(uint256 state, bool hotOk, uint32 leaf, bool recOk) internal {
        // the transaction number never reaches 2^64 in any lifetime; everything below that is covered
        vm.assume(state & NONCE_MASK < type(uint64).max);
        vm.store(address(acct), bytes32(0), bytes32(state));
        vm.store(address(acct), bytes32(HOT), bytes32((uint256(leaf) << 8) | (hotOk ? 1 : 0)));
        vm.store(address(acct), bytes32(REC), bytes32(uint256(recOk ? 1 : 0)));
    }

    function _state() internal view returns (uint256) {
        return uint256(vm.load(address(acct), bytes32(0)));
    }

    function _asked(uint256 oracle, uint256 i) internal view returns (bytes32) {
        return vm.load(address(acct), bytes32(oracle + i));
    }

    /// The only condition under which the hot key may act: the verifier accepted, and the one-time key it
    /// reports belongs to the tree of the current transaction number.
    function _accepted(uint256 state, bool hotOk, uint32 leaf) internal pure returns (bool) {
        return hotOk && (uint256(leaf) >> HEIGHT) == ((state & NONCE_MASK) & TREE_MASK);
    }

    // What each kind of action must sign, written out here independently of the account's own digest
    // functions: chain, account, transaction number, the action, and the key that comes next.
    function _execDigest(uint256 state, address to, uint256 value, bytes memory data, bytes32 next)
        internal
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                keccak256("RollingAccount.execute"),
                block.chainid,
                address(acct),
                state & NONCE_MASK,
                to,
                value,
                keccak256(data),
                next
            )
        );
    }

    function _batchDigest(uint256 state, RollingAccount.Call[] memory calls, bytes32 next)
        internal
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                keccak256("RollingAccount.executeBatch"),
                block.chainid,
                address(acct),
                state & NONCE_MASK,
                keccak256(abi.encode(calls)),
                next
            )
        );
    }

    function _recoverDigest(uint256 state, bytes32 newRoot) internal view returns (bytes32) {
        return keccak256(
            abi.encode(keccak256("RollingAccount.recover"), block.chainid, address(acct), state & NONCE_MASK, newRoot)
        );
    }

    function _userOpDigest(bytes32 userOpHash, bytes32 next) internal pure returns (bytes32) {
        return keccak256(abi.encode(keccak256("RollingAccount4337.userOp"), userOpHash, next));
    }

    function _rolled(uint256 state, bytes32 next) internal pure returns (uint256) {
        return (uint256(next) & ~NONCE_MASK) | ((state & NONCE_MASK) + 1);
    }

    /*//////////////////////////////////////////////////////////////
                         execute: the direct path
    //////////////////////////////////////////////////////////////*/

    /// A direct call is accepted exactly when the verifier accepts a key of the current tree. Then the
    /// key in force becomes the signed next key and the number grows by one. Otherwise the call reverts
    /// and nothing changes. An accepted call can still be refused for one reason only, its gas floor, and
    /// that too changes nothing. Gas is symbolic here, so every floor but zero can refuse.
    function check_execute_rolls_iff_accepted(
        uint256 state,
        bool hotOk,
        uint32 leaf,
        uint256 value,
        bytes32 next,
        bytes memory data,
        bytes memory sig
    ) public {
        _given(state, hotOk, leaf, false);
        (bool done,) =
            address(acct).call(abi.encodeCall(RollingAccount.execute, (address(witness), value, data, next, sig)));
        if (!_accepted(state, hotOk, leaf)) {
            assert(!done);
            assert(_state() == state);
        } else if (done) {
            assert(_state() == _rolled(state, next));
        } else {
            assert(uint256(next) & GAS_FLOOR_MASK != 0);
            assert(_state() == state);
            assert(address(witness).balance == 0);
        }
    }

    /// What the verifier is asked is what the call says: the stored key, the tree height, and the digest
    /// of exactly this callee, value, data and next key under the current number. The gas floor is in the
    /// word with the next key, so it is under the same digest.
    function check_execute_verifies_this_call(
        uint256 state,
        uint32 leaf,
        uint256 value,
        bytes32 next,
        bytes memory data,
        bytes memory sig
    ) public {
        _given(state, true, leaf, false);
        vm.assume(_accepted(state, true, leaf));
        vm.assume((state & NONCE_MASK) >> (TS_LOG_LIFETIME - HEIGHT) == 0); // first epoch: the seed is the account's
        bytes32 digest = _execDigest(state, address(witness), value, data, next);
        assert(acct.digest(address(witness), value, data, next) == digest);
        (bool done,) =
            address(acct).call(abi.encodeCall(RollingAccount.execute, (address(witness), value, data, next, sig)));
        if (!done) {
            assert(uint256(next) & GAS_FLOOR_MASK != 0); // refused for its gas floor: nothing to inspect
            return;
        }
        assert(_asked(HOT, 1) == SEED);
        assert(uint256(_asked(HOT, 2)) == HEIGHT);
        assert(_asked(HOT, 3) == bytes32(state));
        assert(_asked(HOT, 4) == digest);
        assert(_asked(HOT, 5) == keccak256(sig));
    }

    /// The callee already sees the new key: all state is final before the external call, so re-entering
    /// the account cannot use the old one.
    function check_callee_sees_the_rolled_key(uint256 state, uint32 leaf, bytes32 next, bytes memory sig) public {
        _given(state, true, leaf, false);
        vm.assume(_accepted(state, true, leaf));
        acct.execute(address(witness), 0, "", next, sig);
        assert(witness.seenNonce() == uint64(state & NONCE_MASK) + 1);
        assert(uint256(witness.seenRoot()) == uint256(next) & ~NONCE_MASK);
    }

    /// A failing inner call does not undo the roll: the signature is public by then.
    function check_failed_call_still_rolls(uint256 state, uint32 leaf, bytes32 next, bytes memory sig) public {
        _given(state, true, leaf, false);
        vm.assume(_accepted(state, true, leaf));
        witness.setFail(true);
        (bool success,) = acct.execute(address(witness), 0, "", next, sig);
        assert(!success);
        assert(_state() == _rolled(state, next));
    }

    /*//////////////////////////////////////////////////////////////
                                recover
    //////////////////////////////////////////////////////////////*/

    /// Recovery is accepted exactly when the recovery verifier accepts, whoever calls. It installs the
    /// signed key and moves the number by one. The hot oracle's answer is irrelevant.
    function check_recover_rolls_iff_accepted(
        uint256 state,
        bool hotOk,
        uint32 leaf,
        bool recOk,
        bytes32 newRoot,
        bytes memory sig,
        address caller
    ) public {
        _given(state, hotOk, leaf, recOk);
        bytes32 digest = _recoverDigest(state, newRoot);
        assert(acct.recoverDigest(newRoot) == digest);
        vm.prank(caller);
        (bool done,) = address(acct).call(abi.encodeCall(RollingAccount.recover, (newRoot, sig)));
        assert(done == recOk);
        assert(_state() == (recOk ? _rolled(state, newRoot) : state));
        if (recOk) {
            assert(_asked(REC, 1) == SEED);
            assert(_asked(REC, 2) == RECOVERY_KEY);
            assert(_asked(REC, 3) == digest);
        }
    }

    /*//////////////////////////////////////////////////////////////
                               ERC-4337
    //////////////////////////////////////////////////////////////*/

    function _op(bytes32 next, bytes memory sig) internal view returns (PackedUserOperation memory op) {
        op.sender = address(acct);
        op.signature = abi.encodePacked(next, sig);
    }

    /// Validation by the EntryPoint returns 0 and rolls exactly when the verifier accepts a key of the
    /// current tree; otherwise it returns 1 and leaves the key alone. It never reverts for a bad signature.
    function check_validate_rolls_iff_accepted(
        uint256 state,
        bool hotOk,
        uint32 leaf,
        bytes32 next,
        bytes32 userOpHash,
        uint256 missing,
        bytes memory sig
    ) public {
        _given(state, hotOk, leaf, false);
        vm.assume(missing <= 1 ether);
        uint256 held = EP.balance;
        vm.prank(EP);
        uint256 result = acct.validateUserOp(_op(next, sig), userOpHash, missing);
        // The prefund is paid whatever the verdict: a bundler estimates with a placeholder signature.
        assert(EP.balance == held + missing);
        if (_accepted(state, hotOk, leaf)) {
            assert(result == 0);
            assert(_state() == _rolled(state, next));
            assert(_asked(HOT, 4) == _userOpDigest(userOpHash, next));
            assert(acct.userOpDigest(userOpHash, next) == _userOpDigest(userOpHash, next));
            assert(_asked(HOT, 5) == keccak256(sig));
        } else {
            assert(result == 1);
            assert(_state() == state);
        }
    }

    /// A signature field too short to hold a next key is a failed validation, not a roll.
    function check_validate_rejects_a_short_signature_field(uint256 state, uint32 leaf, bytes32 userOpHash) public {
        _given(state, true, leaf, false);
        PackedUserOperation memory op;
        op.sender = address(acct);
        op.signature = hex"00112233445566778899aabbccddeeff00112233445566778899aabbccddee"; // 31 bytes
        uint256 held = EP.balance;
        vm.prank(EP);
        assert(acct.validateUserOp(op, userOpHash, 1 gwei) == 1);
        assert(_state() == state);
        assert(EP.balance == held + 1 gwei);
    }

    /// Nobody but the EntryPoint can validate or execute through the ERC-4337 path, even with a signature
    /// the verifier would accept.
    function check_only_the_entry_point(uint256 state, uint32 leaf, bytes32 next, address caller, bytes memory sig)
        public
    {
        _given(state, true, leaf, false);
        vm.assume(caller != EP);
        vm.prank(caller);
        (bool a,) =
            address(acct).call(abi.encodeCall(RollingAccount4337.validateUserOp, (_op(next, sig), bytes32(0), 0)));
        vm.prank(caller);
        (bool b,) =
            address(acct).call(abi.encodeCall(RollingAccount4337.executeFromEntryPoint, (address(witness), 1, "")));
        vm.prank(caller);
        (bool c,) = address(acct)
            .call(abi.encodeCall(RollingAccount4337.executeBatchFromEntryPoint, (new RollingAccount.Call[](0))));
        assert(!a && !b && !c);
        assert(_state() == state);
        assert(address(witness).balance == 0);
    }

    /// The second half of a batch can only be entered by the account itself.
    function check_run_batch_only_self(address caller) public {
        vm.assume(caller != address(acct));
        RollingAccount.Call[] memory calls = new RollingAccount.Call[](1);
        calls[0] = RollingAccount.Call(address(witness), 1 ether, "");
        vm.prank(caller);
        (bool done,) = address(acct).call(abi.encodeCall(RollingAccount.runBatch, (calls)));
        assert(!done);
        assert(address(witness).balance == 0);
    }

    /*//////////////////////////////////////////////////////////////
                     the key moves only by a signature
    //////////////////////////////////////////////////////////////*/

    /// The same rule for a batch: accepted exactly when the verifier accepts a key of the current tree,
    /// and an accepted batch is refused only for its gas floor, with nothing changed.
    function check_batch_rolls_iff_accepted(
        uint256 state,
        bool hotOk,
        uint32 leaf,
        uint256 value,
        bytes32 next,
        bytes memory sig
    ) public {
        _given(state, hotOk, leaf, false);
        RollingAccount.Call[] memory calls = new RollingAccount.Call[](2);
        calls[0] = RollingAccount.Call(address(witness), value, "");
        calls[1] = RollingAccount.Call(address(0xBEEF), 0, "");
        bytes32 digest = _batchDigest(state, calls, next);
        assert(acct.batchDigest(calls, next) == digest);
        (bool done,) = address(acct).call(abi.encodeCall(RollingAccount.executeBatch, (calls, next, sig)));
        if (_accepted(state, hotOk, leaf) && done) {
            assert(_state() == _rolled(state, next));
            assert(_asked(HOT, 4) == digest);
        } else {
            // not accepted, or accepted and refused for its gas floor
            assert(!done);
            if (_accepted(state, hotOk, leaf)) assert(uint256(next) & GAS_FLOOR_MASK != 0);
            assert(_state() == state);
            assert(address(witness).balance == 0);
        }
    }

    /// A batch is all or nothing, and the key rolls either way.
    function check_failed_batch_moves_nothing_but_the_key(uint256 state, uint32 leaf, bytes32 next, bytes memory sig)
        public
    {
        _given(state, true, leaf, false);
        vm.assume(_accepted(state, true, leaf));
        RollingAccount.Call[] memory calls = new RollingAccount.Call[](2);
        calls[0] = RollingAccount.Call(address(0xBEEF), 1 ether, "");
        calls[1] = RollingAccount.Call(address(witness), 0, "");
        witness.setFail(true);
        bool success = acct.executeBatch(calls, next, sig);
        assert(!success);
        assert(address(0xBEEF).balance == 0);
        assert(_state() == _rolled(state, next));
    }

    /// Receiving ETH changes nothing but the balance.
    function check_receiving_eth_does_not_touch_the_key(uint256 state, uint32 leaf, address from, uint256 amount)
        public
    {
        _given(state, true, leaf, true);
        vm.assume(amount <= 1 ether);
        vm.deal(from, amount);
        vm.prank(from);
        (bool done,) = address(acct).call{value: amount}("");
        assert(done);
        assert(_state() == state);
    }

    // The checks above cover every function of the account that can change state: execute,
    // executeBatch, runBatch, recover, validateUserOp, executeFromEntryPoint, executeBatchFromEntryPoint
    // and receive. tools/check_entry_points.py fails if the compiled contract has any other.

    /// The three kinds of signed message can never be confused: their digests differ for all arguments.
    function check_digests_of_different_actions_differ(
        address to,
        uint256 value,
        bytes memory data,
        bytes32 next,
        bytes32 newRoot,
        bytes32 userOpHash
    ) public view {
        bytes32 a = acct.digest(to, value, data, next);
        bytes32 b = acct.recoverDigest(newRoot);
        bytes32 c = acct.userOpDigest(userOpHash, next);
        assert(a != b && b != c && a != c);
    }
}
