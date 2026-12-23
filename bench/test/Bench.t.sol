// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {TSXMSS} from "ours/libraries/TSXMSS.sol";
import {WOTSPlus128} from "qvault/WOTSPlus128.sol";
import {XMSS as QuantaXMSS} from "quanta/XMSS.sol";

/// Every verifier is measured the same way: gasleft() around the library call inside an external
/// function that received the signature as calldata. Tree height 10 everywhere.
contract Harness {
    function ours(bytes32 ps, bytes32 root, bytes32 m, bytes calldata sig) external view returns (uint256 g, bool ok) {
        g = gasleft();
        (ok,) = TSXMSS.verify(ps, 10, root, m, sig);
        g -= gasleft();
    }

    function qvault(uint32 leaf, bytes32 rnd, bytes32 action, bytes calldata wots, bytes32[] calldata proof)
        external
        view
        returns (uint256 g)
    {
        g = gasleft();
        WOTSPlus128.recoverRoot(1, address(this), bytes32(uint256(7)), 0, leaf, 10, rnd, action, wots, proof);
        g -= gasleft();
    }

    /// Quanta's account decodes the signature from calldata into memory arrays first; that decode is
    /// part of what its verification costs, so it is inside the measured region.
    function quanta(bytes32 seed, bytes32 root, bytes32 m, bytes calldata signature) external view returns (uint256 g) {
        g = gasleft();
        (, uint32 leaf, bytes32[] memory ots, bytes32[] memory path) =
            abi.decode(signature, (uint8, uint32, bytes32[], bytes32[]));
        QuantaXMSS.computeRoot(seed, root, leaf, m, ots, path);
        g -= gasleft();
    }
}

contract BenchTest is Test {
    Harness s;
    uint256 constant N = 64;

    function setUp() public {
        s = new Harness();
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

    function _words(bytes32 salt, uint256 n) internal pure returns (bytes32[] memory w) {
        w = new bytes32[](n);
        for (uint256 i = 0; i < n; i++) {
            w[i] = keccak256(abi.encode(salt, i));
        }
    }

    function _report(string memory name, uint256 sum, uint256 lo, uint256 hi, uint256 sigBytes) internal {
        emit log_string(name);
        emit log_named_uint("  signature bytes", sigBytes);
        emit log_named_uint("  verify gas avg", sum / N);
        emit log_named_uint("  verify gas min", lo);
        emit log_named_uint("  verify gas max", hi);
        emit log_named_uint("  verify + signature calldata (16 gas/byte)", sum / N + 16 * sigBytes);
    }

    /// Ours: a valid signature (every valid signature costs the same; random bytes would not hit the target sum).
    function test_ours() public {
        string memory json = vm.readFile("../test/vectors/ts.json");
        bytes memory sig = vm.parseJsonBytes(json, ".[7].sigBytes");
        (uint256 g, bool ok) = s.ours(
            bytes32(vm.parseJsonBytes(json, ".[7].pubSeed")),
            bytes32(vm.parseJsonBytes(json, ".[7].root")),
            vm.parseJsonBytes32(json, ".[7].msg"),
            sig
        );
        assertTrue(ok);
        emit log_string("ours TS-XMSS h=10 (valid signature, constant cost)");
        emit log_named_uint("  signature bytes", sig.length);
        emit log_named_uint("  verify gas", g);
        emit log_named_uint("  verify + signature calldata (16 gas/byte)", g + 16 * sig.length);
    }

    /// QVault and Quanta use a checksum, so cost depends on the message digits. Random chain values and
    /// random messages walk the same number of steps as valid signatures do on average.
    function test_qvault() public {
        uint256 sum;
        uint256 lo = type(uint256).max;
        uint256 hi;
        for (uint256 i = 0; i < N; i++) {
            bytes32 k = keccak256(abi.encode("qv", i));
            uint256 g = s.qvault(uint32(uint256(k) % 1024), k, keccak256(abi.encode(k)), _rand(k, 560), _words(k, 10));
            sum += g;
            if (g < lo) lo = g;
            if (g > hi) hi = g;
        }
        _report("QVault WOTSPlus128.recoverRoot depth 10", sum, lo, hi, 4 + 32 + 560 + 320);
    }

    function test_quanta() public {
        uint256 sum;
        uint256 lo = type(uint256).max;
        uint256 hi;
        uint256 len;
        for (uint256 i = 0; i < N; i++) {
            bytes32 k = keccak256(abi.encode("qa", i));
            bytes memory signature =
                abi.encode(uint8(0), uint32(uint256(k) % 1024), _words(k, 67), _words(keccak256(abi.encode(k)), 10));
            len = signature.length;
            uint256 g = s.quanta(k, keccak256(abi.encode(k, 1)), keccak256(abi.encode(k, 2)), signature);
            sum += g;
            if (g < lo) lo = g;
            if (g > hi) hi = g;
        }
        _report("Quanta XMSS.computeRoot height 10 (incl. abi.decode)", sum, lo, hi, len);
    }
}
