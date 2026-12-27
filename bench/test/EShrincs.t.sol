// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Caller} from "./External.t.sol";
import {EShrincsVerifier} from "../rivals/EShrincs.sol";
import {EShrincsSigner} from "../rivals/EShrincsSigner.sol";

/// E-SHRINCS (ethereum-magicians.org/t/30740): one WOTS+C key per transaction and no tree, with a
/// stateless leanSPHINCS key behind it. The proposal is a transaction type and ships a client patch, no
/// contract, so the verifier measured here is this repository's, written from section 4.2 of the
/// specification: w = 16, 32 chains, digit sum 240, a 546-byte signature. Its authors estimate the
/// pure-EVM form at about 40,000 gas with the signature's calldata at 16 gas per byte.
/// Measured like the other standalone contracts: a STATICCALL from Caller.
contract EShrincsBenchTest is Test, EShrincsSigner {
    uint256 constant N = 64;

    function test_eshrincs_wotsc() public {
        Caller c = new Caller();
        address v = address(new EShrincsVerifier());
        address acct = address(0xA11CE);
        uint256 sum;
        uint256 lo = type(uint256).max;
        uint256 hi;
        uint256 len;
        for (uint256 n = 0; n < N; n++) {
            Key memory k = _keygen(keccak256(abi.encode("eshrincs", n)), acct, uint64(n));
            bytes32 txHash = keccak256(abi.encode("tx", n));
            bytes memory sig = _sign(k, txHash, k.pk);
            bytes memory cd =
                abi.encodeCall(EShrincsVerifier.recover, (block.chainid, acct, uint64(n), txHash, k.pk, sig));
            (uint256 g, bytes memory ret) = c.measure(v, cd);
            assertEq(abi.decode(ret, (bytes32)), k.pk);
            // one changed byte must not recover the same key
            sig[40] ^= 0x01;
            cd = abi.encodeCall(EShrincsVerifier.recover, (block.chainid, acct, uint64(n), txHash, k.pk, sig));
            (, ret) = c.measure(v, cd);
            assertTrue(abi.decode(ret, (bytes32)) != k.pk);
            len = sig.length;
            sum += g;
            if (g < lo) lo = g;
            if (g > hi) hi = g;
        }
        emit log_string("E-SHRINCS WOTS+C, w = 16 (one key per transaction, no tree; verifier written here)");
        emit log_named_uint("  signature bytes", len);
        emit log_named_uint("  verify gas avg", sum / N);
        emit log_named_uint("  verify gas min", lo);
        emit log_named_uint("  verify gas max", hi);
        emit log_named_uint("  verify + signature calldata (16 gas/byte)", sum / N + 16 * len);
    }
}
