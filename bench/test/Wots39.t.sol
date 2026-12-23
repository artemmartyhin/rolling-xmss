// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {WOTSPlusLib} from "wots39/WOTSPlusLib.sol";

/// WOTS-39 (github.com/opus-lux/wots39): a single one-time signature without a tree, keccak256 with
/// 32-byte chain values. Measured the way Bench.t.sol measures library verifiers: gasleft() around
/// the internal entry point, signature already in calldata.
contract Wots39Harness {
    /// l1 and l2 are the values the library's wotsParams returns for w.
    function verify(bytes32 pk, bytes32 anchor, bytes32 m, bytes calldata sig, uint16 w, uint256 l1, uint256 l2)
        external
        view
        returns (uint256 g)
    {
        g = gasleft();
        WOTSPlusLib._verify(pk, anchor, m, sig, w, l1, l2, l1 + l2);
        g -= gasleft();
    }
}

contract Wots39Test is Test {
    Wots39Harness s;
    uint256 constant N = 64;

    function setUp() public {
        s = new Wots39Harness();
    }

    function _rand(bytes32 salt, uint256 len) internal pure returns (bytes memory b) {
        b = new bytes(len);
        for (uint256 i = 0; i < (len + 31) / 32; i++) {
            bytes32 v = keccak256(abi.encode(salt, i));
            assembly {
                mstore(add(add(b, 32), mul(i, 32)), v)
            }
        }
    }

    /// The scheme has a checksum, so the cost depends only on the message digits: random chain values
    /// and random messages walk as many steps as valid signatures do on average (as for QVault and
    /// Quanta in Bench.t.sol).
    function _run(string memory name, uint16 w, uint256 l1, uint256 l2) internal {
        (uint256 p1, uint256 p2,) = WOTSPlusLib.wotsParams(w);
        assertEq(p1, l1);
        assertEq(p2, l2);
        uint256 sum;
        uint256 lo = type(uint256).max;
        uint256 hi;
        uint256 len = (l1 + l2) * 32;
        for (uint256 i = 0; i < N; i++) {
            bytes32 k = keccak256(abi.encode("w39", w, i));
            uint256 g = s.verify(k, keccak256(abi.encode(k, 1)), keccak256(abi.encode(k, 2)), _rand(k, len), w, l1, l2);
            sum += g;
            if (g < lo) lo = g;
            if (g > hi) hi = g;
        }
        emit log_string(name);
        emit log_named_uint("  signature bytes", len);
        emit log_named_uint("  verify gas avg", sum / N);
        emit log_named_uint("  verify gas min", lo);
        emit log_named_uint("  verify gas max", hi);
        emit log_named_uint("  verify + signature calldata (16 gas/byte)", sum / N + 16 * len);
    }

    function test_wots39_w16() public {
        _run("WOTS-39 WOTSPlusLib w=16 (one-time, no tree)", 16, 64, 3);
    }

    function test_wots39_w256() public {
        _run("WOTS-39 WOTSPlusLib w=256 (one-time, no tree)", 256, 32, 2);
    }
}
