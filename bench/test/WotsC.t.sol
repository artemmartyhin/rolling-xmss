// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Caller} from "./External.t.sol";
import {WotsCVerifier} from "wotsc/WotsCVerifier.sol";

/// RivaLabs WOTS+C (github.com/RivaLabs-Core/NiceTry at 40a1286, other-implementations/wots): one
/// target-sum Winternitz key per transaction and no tree. w = 32, 26 chains, 16-byte chain values, a
/// 468-byte blob. The authors moved to FORS+C afterwards; the verifier is measured here because it is the
/// shortest hash-based signature with a published EVM verifier that this harness knows of.
/// Measured like the other standalone contracts: a STATICCALL from Caller.
contract WotsCTest is Test {
    uint256 constant L = 26;
    uint256 constant WMAX = 31;
    uint256 constant TARGET = 403;
    uint256 constant N = 64;

    Caller c;
    address v;

    function setUp() public {
        c = new Caller();
        v = address(new WotsCVerifier());
    }

    function _step(bytes16 seed, uint256 i, uint256 s, bytes16 cur) internal pure returns (bytes16) {
        return bytes16(keccak256(abi.encodePacked(seed, bytes32((i << 32) | s), cur)));
    }

    function _digit(bytes32 h, uint256 i) internal pure returns (uint256) {
        return (uint256(h) >> (251 - 5 * i)) & 31;
    }

    /// A signer written from the verifier: keys from a salt, counter ground until the digits sum to TARGET.
    function _sign(bytes32 salt, bytes32 digest) internal pure returns (bytes memory blob, address signer) {
        bytes16 seed = bytes16(keccak256(abi.encode(salt, "seed")));
        bytes32 r = keccak256(abi.encode(salt, "r"));
        bytes32 h;
        uint32 ctr;
        for (;; ctr++) {
            h = keccak256(abi.encodePacked(r, bytes4(ctr), digest));
            uint256 sum;
            for (uint256 i = 0; i < L; i++) {
                sum += _digit(h, i);
            }
            if (sum == TARGET) break;
        }
        bytes memory chains;
        bytes memory pks;
        for (uint256 i = 0; i < L; i++) {
            bytes16 cur = bytes16(keccak256(abi.encode(salt, "sk", i)));
            uint256 d = _digit(h, i);
            for (uint256 s = 0; s < d; s++) {
                cur = _step(seed, i, s, cur);
            }
            chains = abi.encodePacked(chains, cur);
            for (uint256 s = d; s < WMAX; s++) {
                cur = _step(seed, i, s, cur);
            }
            pks = abi.encodePacked(pks, cur);
        }
        bytes16 root = bytes16(keccak256(abi.encodePacked(seed, bytes32(uint256(1) << 96), pks)));
        signer = address(uint160(uint256(keccak256(abi.encodePacked(seed, root)))));
        blob = abi.encodePacked(chains, r, bytes4(ctr), seed);
    }

    function test_rivalabs_wotsc() public {
        uint256 sum;
        uint256 lo = type(uint256).max;
        uint256 hi;
        uint256 len;
        for (uint256 k = 0; k < N; k++) {
            bytes32 salt = keccak256(abi.encode("wotsc", k));
            bytes32 digest = keccak256(abi.encode(salt, "digest"));
            (bytes memory blob, address signer) = _sign(salt, digest);
            (uint256 g, bytes memory ret) = c.measure(v, abi.encodeCall(WotsCVerifier.wrecover, (blob, digest)));
            assertEq(abi.decode(ret, (address)), signer);
            // one changed byte must not recover the same address
            blob[5] ^= 0x01;
            (, ret) = c.measure(v, abi.encodeCall(WotsCVerifier.wrecover, (blob, digest)));
            assertTrue(abi.decode(ret, (address)) != signer);
            len = blob.length;
            sum += g;
            if (g < lo) lo = g;
            if (g > hi) hi = g;
        }
        emit log_string("RivaLabs WOTS+C (one key per transaction, no tree)");
        emit log_named_uint("  signature bytes", len);
        emit log_named_uint("  verify gas avg", sum / N);
        emit log_named_uint("  verify gas min", lo);
        emit log_named_uint("  verify gas max", hi);
        emit log_named_uint("  verify + signature calldata (16 gas/byte)", sum / N + 16 * len);
    }
}
