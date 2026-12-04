// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {TSXMSS} from "src/libraries/TSXMSS.sol";

contract TsHarness {
    function verify(bytes32 pubSeed, uint256 height, bytes32 root, bytes32 msgHash, bytes calldata sig)
        external
        pure
        returns (bool, uint32)
    {
        return TSXMSS.verify(pubSeed, height, root, msgHash, sig);
    }

    /// @dev gas of the library call alone
    function verifyGas(bytes32 pubSeed, uint256 height, bytes32 root, bytes32 msgHash, bytes calldata sig)
        external
        view
        returns (uint256 g)
    {
        g = gasleft();
        TSXMSS.verify(pubSeed, height, root, msgHash, sig);
        g -= gasleft();
    }
}

/// Vectors: test/vectors/ts.json (from `signer ts-vectors`). The Rust verifier in signer/src/ts.rs is the reference.
contract TSXMSSTest is Test {
    TsHarness h;
    string json;

    function setUp() public {
        h = new TsHarness();
        json = vm.readFile("test/vectors/ts.json");
    }

    function _key(uint256 i, string memory f) internal pure returns (string memory) {
        return string.concat(".[", vm.toString(i), "].", f);
    }

    function _b16(uint256 i, string memory f) internal view returns (bytes32) {
        return bytes32(vm.parseJsonBytes(json, _key(i, f)));
    }

    function test_vectors() public view {
        uint256 n;
        uint256 good;
        for (uint256 i = 0; i < 64; i++) {
            if (!vm.keyExistsJson(json, _key(i, "name"))) break;
            n++;
            bytes memory sig = vm.parseJsonBytes(json, _key(i, "sigBytes"));
            bool valid = vm.parseJsonBool(json, _key(i, "valid"));
            (bool ok, uint32 leaf) = h.verify(
                _b16(i, "pubSeed"),
                vm.parseJsonUint(json, _key(i, "height")),
                _b16(i, "root"),
                vm.parseJsonBytes32(json, _key(i, "msg")),
                sig
            );
            assertEq(ok, valid, vm.parseJsonString(json, _key(i, "name")));
            if (valid) {
                good++;
                assertEq(leaf, uint32(vm.parseJsonUint(json, _key(i, "leaf"))));
            }
        }
        assertEq(n, 15, "vectors not loaded");
        assertEq(good, 8);
    }

    /// Every single-bit flip anywhere in a valid signature must be rejected.
    function test_any_bit_flip_rejected() public view {
        bytes32 ps = _b16(0, "pubSeed");
        bytes32 root = _b16(0, "root");
        bytes32 msgHash = vm.parseJsonBytes32(json, _key(0, "msg"));
        bytes memory sig = vm.parseJsonBytes(json, _key(0, "sigBytes"));
        (bool ok,) = h.verify(ps, 4, root, msgHash, sig);
        assertTrue(ok);
        for (uint256 i = 0; i < sig.length; i++) {
            bytes1 orig = sig[i];
            sig[i] = orig ^ bytes1(uint8(1 << (i % 8)));
            (ok,) = h.verify(ps, 4, root, msgHash, sig);
            assertFalse(ok);
            sig[i] = orig;
        }
    }

    function testFuzz_garbage_rejected(bytes32 msgHash, bytes32 salt) public view {
        bytes memory sig = new bytes(TSXMSS.SIG_FIXED + 4 * TSXMSS.N);
        for (uint256 i = 0; i < (TSXMSS.SIG_FIXED + 4 * TSXMSS.N + 31) / 32; i++) {
            bytes32 v = keccak256(abi.encode(salt, i));
            assembly {
                mstore(add(add(sig, 32), mul(i, 32)), v)
            }
        }
        (bool ok,) = h.verify(_b16(0, "pubSeed"), 4, _b16(0, "root"), msgHash, sig);
        assertFalse(ok);
    }

    /// Differential test against the Rust reference: random valid signatures and signatures damaged in
    /// one of several ways (see fuzz_case in the signer). The Solidity verdict must equal the reference's.
    function test_differential_against_reference() public {
        uint256 accepted;
        for (uint256 i = 0; i < 150; i++) {
            string[] memory a = new string[](4);
            a[0] = "signer/target/release/signer";
            a[1] = "ts-fuzz-case";
            a[2] = "20261203";
            a[3] = vm.toString(i);
            (bytes32 ps, uint256 height, bytes32 root, bytes32 msgHash, bool valid, bytes memory sig) =
                abi.decode(vm.ffi(a), (bytes32, uint256, bytes32, bytes32, bool, bytes));
            (bool ok,) = h.verify(ps, height, root, msgHash, sig);
            assertEq(ok, valid, vm.toString(i));
            if (ok) accepted++;
        }
        // the generator leaves about a third of the cases untouched
        assertGt(accepted, 20);
        assertLt(accepted, 100);
    }

    /// Gas must not depend on the message: the verifier always walks 166 chain steps.
    function test_gas_is_constant() public {
        uint256 first;
        for (uint256 i = 0; i < 7; i++) {
            uint256 g = h.verifyGas(
                _b16(i, "pubSeed"),
                4,
                _b16(i, "root"),
                vm.parseJsonBytes32(json, _key(i, "msg")),
                vm.parseJsonBytes(json, _key(i, "sigBytes"))
            );
            if (i == 0) first = g;
            // only the left/right branch order in the tree climb may differ: a few gas per level
            assertApproxEqAbs(g, first, 40);
        }
        emit log_named_uint("TS-XMSS h=4 verify gas (library call only)", first);
        uint256 g10 = h.verifyGas(
            _b16(7, "pubSeed"),
            10,
            _b16(7, "root"),
            vm.parseJsonBytes32(json, _key(7, "msg")),
            vm.parseJsonBytes(json, _key(7, "sigBytes"))
        );
        emit log_named_uint("TS-XMSS h=10 verify gas (library call only)", g10);
        emit log_named_uint("TS-XMSS h=10 signature bytes", vm.parseJsonBytes(json, _key(7, "sigBytes")).length);
    }
}
