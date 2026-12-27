// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {
    EShrincsVerifier,
    EShrincsAccountBase,
    EShrincsAccount,
    EShrincsAccountPacked
} from "../../bench/rivals/EShrincs.sol";
import {EShrincsSigner} from "../../bench/rivals/EShrincsSigner.sol";

/// @notice E-SHRINCS's everyday signature as a contract account, measured as `RollingAccount.execute` is:
///         one whole transaction, an empty call to a fresh address. See bench/rivals/EShrincs.sol for what
///         is and is not the proposal's.
/// @dev The signer, bench/rivals/EShrincsSigner.sol, is a second reading of the same specification.
contract EShrincsTest is Test, EShrincsSigner {
    function _lastTxGas() internal view returns (uint256 used) {
        (bool ok, bytes memory r) = address(vm).staticcall(abi.encodeWithSignature("lastCallGas()"));
        require(ok && r.length >= 64, "lastCallGas");
        assembly ("memory-safe") {
            used := mload(add(r, 64))
        }
    }

    function test_verifier_agrees_with_the_plain_signer() public {
        EShrincsVerifier v = new EShrincsVerifier();
        address acct = address(0xA11CE);
        for (uint256 n = 0; n < 8; n++) {
            Key memory k = _keygen(keccak256(abi.encode("key", n)), acct, uint64(n));
            bytes32 txHash = keccak256(abi.encode("tx", n));
            bytes memory sig = _sign(k, txHash, k.pk);
            assertEq(sig.length, 546);
            assertEq(v.recover(block.chainid, acct, uint64(n), txHash, k.pk, sig), k.pk);
            // another message, another nonce, another account, a damaged chain value, a damaged counter
            assertTrue(v.recover(block.chainid, acct, uint64(n), ~txHash, k.pk, sig) != k.pk);
            assertTrue(v.recover(block.chainid, acct, uint64(n) + 1, txHash, k.pk, sig) != k.pk);
            assertTrue(v.recover(block.chainid, address(0xB0B), uint64(n), txHash, k.pk, sig) != k.pk);
            sig[40 + 16 * n] ^= 0x01;
            assertTrue(v.recover(block.chainid, acct, uint64(n), txHash, k.pk, sig) != k.pk);
            sig[40 + 16 * n] ^= 0x01;
            sig[33] ^= 0x01;
            assertTrue(v.recover(block.chainid, acct, uint64(n), txHash, k.pk, sig) != k.pk);
        }
    }

    function _measure(EShrincsAccountBase acct, string memory name) internal {
        address to = address(0xBEEF);
        // Transaction 0 warms nothing that transaction 1 uses, but it leaves the nonce slot non-zero,
        // which is the state every later transaction of the account finds. Transaction 1 is measured.
        Key memory k0 = _keygen(keccak256(abi.encode(name, uint256(0))), address(acct), 0);
        Key memory k1 = _keygen(keccak256(abi.encode(name, uint256(1))), address(acct), 1);
        Key memory k2 = _keygen(keccak256(abi.encode(name, uint256(2))), address(acct), 2);
        (bytes32 pk,) = acct.keyState();
        bytes memory sig = _sign(k0, acct.digest(address(0xF00D), 0, "", k1.pk), pk);
        (bool ok,) = address(acct).call(abi.encodeCall(acct.execute, (address(0xF00D), 0, "", k1.pk, sig)));
        assertTrue(ok);
        uint256 first = _lastTxGas();

        (pk,) = acct.keyState();
        sig = _sign(k1, acct.digest(to, 0, "", k2.pk), pk);
        bytes memory cd = abi.encodeCall(acct.execute, (to, 0, "", k2.pk, sig));
        (ok,) = address(acct).call(cd);
        uint256 total = _lastTxGas();
        assertTrue(ok);
        (, uint64 nonce) = acct.keyState();
        assertEq(nonce, 2);

        // the signature is spent: the same call again is refused
        (ok,) = address(acct).call(cd);
        assertFalse(ok);

        emit log_string(name);
        emit log_named_uint("  signature bytes", sig.length);
        emit log_named_uint("  calldata bytes", cd.length);
        emit log_named_uint("  first transaction of the account", first);
        emit log_named_uint("  execute: whole transaction gas", total);
        vm.snapshotValue("rivals", string.concat(name, ": signature bytes"), sig.length);
        vm.snapshotValue("rivals", string.concat(name, ": whole transaction gas"), total);
    }

    function test_gas_full_transaction() public {
        _measure(EShrincsAccount(payable(_deploy(false))), "E-SHRINCS account, commitment and nonce in two slots");
    }

    function test_gas_full_transaction_packed() public {
        _measure(EShrincsAccountPacked(payable(_deploy(true))), "E-SHRINCS account, one slot");
    }

    /// The first key is bound to the account's address, so the address is computed before deployment.
    function _deploy(bool packed) internal returns (address acct) {
        string memory name =
            packed ? "E-SHRINCS account, one slot" : "E-SHRINCS account, commitment and nonce in two slots";
        acct = vm.computeCreateAddress(address(this), vm.getNonce(address(this)));
        Key memory k0 = _keygen(keccak256(abi.encode(name, uint256(0))), acct, 0);
        address made = packed ? address(new EShrincsAccountPacked(k0.pk)) : address(new EShrincsAccount(k0.pk));
        assertEq(made, acct);
    }
}
