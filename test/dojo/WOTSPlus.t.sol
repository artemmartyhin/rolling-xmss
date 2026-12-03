// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {WotsHarness} from "test/utils/Harness.sol";

/// Day 1. Make these green by implementing src/WOTSPlus.sol. Vectors: test/vectors/wots.json (from `signer vectors`).
contract WOTSPlusTest is Test {
    WotsHarness h;
    string json;

    function setUp() public {
        h = new WotsHarness();
        json = vm.readFile("test/vectors/wots.json");
    }

    function _key(uint256 i, string memory f) internal pure returns (string memory) {
        return string.concat(".[", vm.toString(i), "].", f);
    }

    /// Sanity: digits of 0x00…00 are 64 zeros + checksum 960 = 0x3C0 → [3, 12, 0]; digits of 0xff…ff are 64×15 + [0,0,0].
    function test_digits_edges() public view {
        uint8[67] memory z = h.digits(bytes32(0));
        for (uint256 i = 0; i < 64; i++) assertEq(z[i], 0);
        assertEq(z[64], 3);
        assertEq(z[65], 12);
        assertEq(z[66], 0);
        uint8[67] memory f = h.digits(bytes32(type(uint256).max));
        for (uint256 i = 0; i < 64; i++) assertEq(f[i], 15);
        assertEq(f[64], 0);
        assertEq(f[65], 0);
        assertEq(f[66], 0);
        // first byte 0xA7 → digits [10, 7]
        uint8[67] memory m = h.digits(bytes32(uint256(0xA7) << 248));
        assertEq(m[0], 10);
        assertEq(m[1], 7);
    }

    function test_vectors() public view {
        uint256 n;
        for (uint256 i = 0; i < 64; i++) {
            if (!vm.keyExistsJson(json, _key(i, "name"))) break;
            n++;
            bytes32 pubSeed = vm.parseJsonBytes32(json, _key(i, "pubSeed"));
            uint32 leaf = uint32(vm.parseJsonUint(json, _key(i, "leaf")));
            bytes32 pkHash = vm.parseJsonBytes32(json, _key(i, "pkHash"));
            bytes32 msgHash = vm.parseJsonBytes32(json, _key(i, "msg"));
            bytes memory sig = vm.parseJsonBytes(json, _key(i, "sigBytes"));
            bool valid = vm.parseJsonBool(json, _key(i, "valid"));
            assertEq(h.verify(pubSeed, leaf, pkHash, msgHash, sig), valid, vm.parseJsonString(json, _key(i, "name")));
        }
        assertGe(n, 7, "vectors not loaded");
    }

    /// Gas of one verification — compare with ecrecover (~3,000 gas). This number is the whole PQ-on-EVM problem.
    function test_gas_verify() public {
        bytes32 pubSeed = vm.parseJsonBytes32(json, _key(0, "pubSeed"));
        bytes32 pkHash = vm.parseJsonBytes32(json, _key(0, "pkHash"));
        bytes32 msgHash = vm.parseJsonBytes32(json, _key(0, "msg"));
        bytes memory sig = vm.parseJsonBytes(json, _key(0, "sigBytes"));
        uint256 g = gasleft();
        bool ok = h.verify(pubSeed, 0, pkHash, msgHash, sig);
        g -= gasleft();
        assertTrue(ok);
        emit log_named_uint("WOTS+ verify gas (incl. call overhead)", g);
    }

    function test_rejects_bad_length() public {
        vm.expectRevert(bytes("WOTS: sig length"));
        h.verify(bytes32(0), 0, bytes32(0), bytes32(0), new bytes(100));
    }
}
