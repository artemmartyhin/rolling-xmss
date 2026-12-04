// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {XmssHarness} from "test/utils/Harness.sol";

/// Reference XMSS verifier. Vectors: test/vectors/xmss.json (height 4, 16 one-time keys).
contract XMSSTest is Test {
    XmssHarness h;
    string json;

    function setUp() public {
        h = new XmssHarness();
        json = vm.readFile("test/vectors/xmss.json");
    }

    function _key(uint256 i, string memory f) internal pure returns (string memory) {
        return string.concat(".[", vm.toString(i), "].", f);
    }

    function test_vectors() public view {
        uint256 n;
        for (uint256 i = 0; i < 64; i++) {
            if (!vm.keyExistsJson(json, _key(i, "name"))) break;
            n++;
            bytes32 pubSeed = vm.parseJsonBytes32(json, _key(i, "pubSeed"));
            uint32 height = uint32(vm.parseJsonUint(json, _key(i, "height")));
            bytes32 root = vm.parseJsonBytes32(json, _key(i, "root"));
            bytes32 msgHash = vm.parseJsonBytes32(json, _key(i, "msg"));
            bytes memory sig = vm.parseJsonBytes(json, _key(i, "sigBytes"));
            bool valid = vm.parseJsonBool(json, _key(i, "valid"));
            (bool ok, uint32 leaf) = h.verify(pubSeed, height, root, msgHash, sig);
            assertEq(ok, valid, vm.parseJsonString(json, _key(i, "name")));
            assertEq(leaf, uint32(vm.parseJsonUint(json, _key(i, "leaf"))));
        }
        assertGe(n, 6, "vectors not loaded");
    }

    function test_gas_verify() public {
        bytes32 pubSeed = vm.parseJsonBytes32(json, _key(0, "pubSeed"));
        bytes32 root = vm.parseJsonBytes32(json, _key(0, "root"));
        bytes32 msgHash = vm.parseJsonBytes32(json, _key(0, "msg"));
        bytes memory sig = vm.parseJsonBytes(json, _key(0, "sigBytes"));
        uint256 g = gasleft();
        (bool ok,) = h.verify(pubSeed, 4, root, msgHash, sig);
        g -= gasleft();
        assertTrue(ok);
        emit log_named_uint("XMSS h=4 verify gas (incl. call overhead)", g);
    }

    function test_rejects_leaf_out_of_range() public {
        bytes32 pubSeed = vm.parseJsonBytes32(json, _key(0, "pubSeed"));
        bytes32 msgHash = vm.parseJsonBytes32(json, _key(0, "msg"));
        bytes memory sig = vm.parseJsonBytes(json, _key(0, "sigBytes"));
        sig[0] = 0x00; sig[1] = 0x00; sig[2] = 0x00; sig[3] = 0x10; // leaf = 16 ≥ 2^4
        vm.expectRevert();
        h.rootFromSig(pubSeed, 4, msgHash, sig);
    }
}
