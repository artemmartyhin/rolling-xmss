// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {FastXMSS} from "src/reference/FastXMSS.sol";
import {WotsHarness, XmssHarness} from "test/utils/Harness.sol";

contract FastHarness {
    /// @dev gas of the library call alone, without the external call and calldata decoding
    function pkGas(bytes32 pubSeed, uint32 leaf, bytes32 msgHash, bytes calldata sig) external view returns (uint256 g) {
        g = gasleft();
        FastXMSS.pkFromSig(pubSeed, leaf, msgHash, sig);
        g -= gasleft();
    }

    function pkFromSig(bytes32 pubSeed, uint32 leaf, bytes32 msgHash, bytes calldata sig) external pure returns (bytes32) {
        return FastXMSS.pkFromSig(pubSeed, leaf, msgHash, sig);
    }

    function rootFromSig(bytes32 pubSeed, uint32 height, bytes32 msgHash, bytes calldata sig) external pure returns (uint32, bytes32) {
        return FastXMSS.rootFromSig(pubSeed, height, msgHash, sig);
    }

    function verify(bytes32 pubSeed, uint32 height, bytes32 root, bytes32 msgHash, bytes calldata sig) external pure returns (bool, uint32) {
        return FastXMSS.verify(pubSeed, height, root, msgHash, sig);
    }
}

/// The Yul verifier must agree with the reference one on the signer's vectors and on arbitrary input.
contract FastXMSSTest is Test {
    FastHarness f;
    WotsHarness w;
    XmssHarness x;
    string wj;
    string xj;

    function setUp() public {
        f = new FastHarness();
        w = new WotsHarness();
        x = new XmssHarness();
        wj = vm.readFile("test/vectors/wots.json");
        xj = vm.readFile("test/vectors/xmss.json");
    }

    function _key(uint256 i, string memory k) internal pure returns (string memory) {
        return string.concat(".[", vm.toString(i), "].", k);
    }

    function test_wots_vectors() public view {
        uint256 n;
        for (uint256 i = 0; i < 64; i++) {
            if (!vm.keyExistsJson(wj, _key(i, "name"))) break;
            bytes memory sig = vm.parseJsonBytes(wj, _key(i, "sigBytes"));
            if (sig.length != 2144) continue; // bad-length vectors revert, covered by the reference tests
            n++;
            bytes32 pubSeed = vm.parseJsonBytes32(wj, _key(i, "pubSeed"));
            uint32 leaf = uint32(vm.parseJsonUint(wj, _key(i, "leaf")));
            bytes32 msgHash = vm.parseJsonBytes32(wj, _key(i, "msg"));
            bool valid = vm.parseJsonBool(wj, _key(i, "valid"));
            bool ok = f.pkFromSig(pubSeed, leaf, msgHash, sig) == vm.parseJsonBytes32(wj, _key(i, "pkHash"));
            assertEq(ok, valid, vm.parseJsonString(wj, _key(i, "name")));
        }
        assertGe(n, 5, "vectors not loaded");
    }

    function test_xmss_vectors() public view {
        uint256 n;
        for (uint256 i = 0; i < 64; i++) {
            if (!vm.keyExistsJson(xj, _key(i, "name"))) break;
            n++;
            bytes32 pubSeed = vm.parseJsonBytes32(xj, _key(i, "pubSeed"));
            uint32 height = uint32(vm.parseJsonUint(xj, _key(i, "height")));
            bytes32 root = vm.parseJsonBytes32(xj, _key(i, "root"));
            bytes32 msgHash = vm.parseJsonBytes32(xj, _key(i, "msg"));
            bytes memory sig = vm.parseJsonBytes(xj, _key(i, "sigBytes"));
            (bool ok, uint32 leaf) = f.verify(pubSeed, height, root, msgHash, sig);
            assertEq(ok, vm.parseJsonBool(xj, _key(i, "valid")), vm.parseJsonString(xj, _key(i, "name")));
            assertEq(leaf, uint32(vm.parseJsonUint(xj, _key(i, "leaf"))));
        }
        assertGe(n, 6, "vectors not loaded");
    }

    /// Any 2144 bytes are a "signature" of something: both implementations must derive the same key.
    function testFuzz_wots_matches_reference(bytes32 pubSeed, uint32 leaf, bytes32 msgHash, bytes32 salt) public view {
        bytes memory sig = new bytes(2144);
        for (uint256 i = 0; i < 67; i++) {
            bytes32 v = keccak256(abi.encode(salt, i));
            assembly {
                mstore(add(add(sig, 32), mul(i, 32)), v)
            }
        }
        assertEq(f.pkFromSig(pubSeed, leaf, msgHash, sig), w.pkFromSig(pubSeed, leaf, msgHash, sig));
    }

    function testFuzz_xmss_matches_reference(bytes32 pubSeed, uint8 h, uint32 leaf, bytes32 msgHash, bytes32 salt) public view {
        uint32 height = uint32(bound(h, 0, 20));
        leaf = uint32(bound(leaf, 0, (uint256(1) << height) - 1));
        bytes memory body = new bytes(2144 + 32 * uint256(height));
        for (uint256 i = 0; i < 67 + uint256(height); i++) {
            bytes32 v = keccak256(abi.encode(salt, i));
            assembly {
                mstore(add(add(body, 32), mul(i, 32)), v)
            }
        }
        bytes memory sig = abi.encodePacked(leaf, body);
        (uint32 l1, bytes32 r1) = f.rootFromSig(pubSeed, height, msgHash, sig);
        (uint32 l2, bytes32 r2) = x.rootFromSig(pubSeed, height, msgHash, sig);
        assertEq(l1, l2);
        assertEq(r1, r2);
    }

    function test_gas() public {
        bytes32 pubSeed = vm.parseJsonBytes32(wj, _key(0, "pubSeed"));
        bytes32 msgHash = vm.parseJsonBytes32(wj, _key(0, "msg"));
        bytes memory sig = vm.parseJsonBytes(wj, _key(0, "sigBytes"));
        uint256 g = gasleft();
        f.pkFromSig(pubSeed, 0, msgHash, sig);
        g -= gasleft();
        emit log_named_uint("Yul WOTS+ pkFromSig gas (incl. call overhead)", g);
        emit log_named_uint("Yul WOTS+ pkFromSig gas (library call only)", f.pkGas(pubSeed, 0, msgHash, sig));
        uint8[67] memory d = w.digits(msgHash);
        uint256 steps;
        for (uint256 i = 0; i < 67; i++) steps += 15 - d[i];
        emit log_named_uint("chain steps for this message", steps);

        pubSeed = vm.parseJsonBytes32(xj, _key(0, "pubSeed"));
        msgHash = vm.parseJsonBytes32(xj, _key(0, "msg"));
        sig = vm.parseJsonBytes(xj, _key(0, "sigBytes"));
        bytes32 root = vm.parseJsonBytes32(xj, _key(0, "root"));
        g = gasleft();
        (bool ok,) = f.verify(pubSeed, 4, root, msgHash, sig);
        g -= gasleft();
        assertTrue(ok);
        emit log_named_uint("Yul XMSS h=4 verify gas (incl. call overhead)", g);
    }
}
