// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {TSFORS} from "src/libraries/TSFORS.sol";

contract ForsHarness {
    function verify(bytes32 pubSeed, bytes32 key, bytes32 msgHash, bytes calldata sig) external pure returns (bool) {
        return TSFORS.verify(pubSeed, key, msgHash, sig);
    }

    /// @dev gas of the library call alone
    function verifyGas(bytes32 pubSeed, bytes32 key, bytes32 msgHash, bytes calldata sig)
        external
        view
        returns (uint256 g)
    {
        g = gasleft();
        TSFORS.verify(pubSeed, key, msgHash, sig);
        g -= gasleft();
    }
}

/// Vectors: test/vectors/fors.json (from `signer fors-vectors`). The Rust verifier in signer/src/fors.rs is the reference.
contract TSFORSTest is Test {
    ForsHarness h;
    string json;

    function setUp() public {
        h = new ForsHarness();
        json = vm.readFile("test/vectors/fors.json");
    }

    function _key(uint256 i, string memory f) internal pure returns (string memory) {
        return string.concat(".[", vm.toString(i), "].", f);
    }

    function _b32(uint256 i, string memory f) internal view returns (bytes32) {
        return bytes32(vm.parseJsonBytes(json, _key(i, f)));
    }

    function test_vectors() public view {
        uint256 n;
        uint256 good;
        for (uint256 i = 0; i < 64; i++) {
            if (!vm.keyExistsJson(json, _key(i, "name"))) break;
            n++;
            bool valid = vm.parseJsonBool(json, _key(i, "valid"));
            bool ok = h.verify(
                _b32(i, "pubSeed"),
                _b32(i, "pk"),
                vm.parseJsonBytes32(json, _key(i, "msg")),
                vm.parseJsonBytes(json, _key(i, "sigBytes"))
            );
            assertEq(ok, valid, vm.parseJsonString(json, _key(i, "name")));
            if (valid) good++;
        }
        assertEq(n, 11, "vectors not loaded");
        assertEq(good, 4);
    }

    /// A single-bit flip anywhere in a valid signature must be rejected. Every byte is covered.
    function test_any_bit_flip_rejected() public view {
        bytes32 ps = _b32(0, "pubSeed");
        bytes32 pk = _b32(0, "pk");
        bytes32 msgHash = vm.parseJsonBytes32(json, _key(0, "msg"));
        bytes memory sig = vm.parseJsonBytes(json, _key(0, "sigBytes"));
        assertEq(sig.length, TSFORS.SIG_LEN);
        assertTrue(h.verify(ps, pk, msgHash, sig));
        for (uint256 i = 0; i < sig.length; i++) {
            bytes1 orig = sig[i];
            sig[i] = orig ^ bytes1(uint8(1 << (i % 8)));
            assertFalse(h.verify(ps, pk, msgHash, sig));
            sig[i] = orig;
        }
    }

    function testFuzz_garbage_rejected(bytes32 msgHash, bytes32 salt) public view {
        bytes memory sig = new bytes(TSFORS.SIG_LEN);
        for (uint256 i = 0; i < (sig.length + 31) / 32; i++) {
            bytes32 v = keccak256(abi.encode(salt, i));
            assembly {
                mstore(add(add(sig, 32), mul(i, 32)), v)
            }
        }
        assertFalse(h.verify(_b32(0, "pubSeed"), _b32(0, "pk"), msgHash, sig));
    }

    function test_gas() public {
        uint256 g = h.verifyGas(
            _b32(0, "pubSeed"),
            _b32(0, "pk"),
            vm.parseJsonBytes32(json, _key(0, "msg")),
            vm.parseJsonBytes(json, _key(0, "sigBytes"))
        );
        emit log_named_uint("FORS verify gas (library call only)", g);
        emit log_named_uint("FORS signature bytes", TSFORS.SIG_LEN);
    }
}
