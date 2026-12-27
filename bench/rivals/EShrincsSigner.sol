// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice A signer for E-SHRINCS's WOTS+C (w = 16), for the tests that measure the verifier next to it.
/// @dev Written plainly from section 4.2 of the specification, with `abi.encodePacked` and no shortcut, so
///      that the verifier in assembly is checked against a second reading of the same text. Keys come from
///      a salt: nothing here is a wallet.
abstract contract EShrincsSigner {
    uint256 constant L = 32;
    uint256 constant TARGET = 240;

    struct Key {
        bytes16 skSeed;
        bytes16 skPrf;
        bytes16 pkSeed;
        bytes leaf;
        bytes32 pk;
    }

    function _adrs(bytes memory leaf, uint8 kind, uint256 i, uint256 j) internal pure returns (bytes memory) {
        return abi.encodePacked(leaf, kind, uint8(i), uint8(j));
    }

    function _f(Key memory k, uint256 i, uint256 j, bytes16 x) internal pure returns (bytes16) {
        return bytes16(keccak256(abi.encodePacked(k.pkSeed, _adrs(k.leaf, 16, i, j), x)));
    }

    function _start(Key memory k, uint256 i) internal pure returns (bytes16) {
        return bytes16(keccak256(abi.encodePacked(k.pkSeed, _adrs(k.leaf, 21, i, 0), k.skSeed)));
    }

    function _keygen(bytes32 salt, address acct, uint64 keyNonce) internal view returns (Key memory k) {
        k.skSeed = bytes16(keccak256(abi.encode(salt, "sk")));
        k.skPrf = bytes16(keccak256(abi.encode(salt, "prf")));
        k.pkSeed = bytes16(keccak256(abi.encode(salt, "pk")));
        k.leaf = abi.encodePacked(block.chainid, acct, keyNonce);
        bytes memory tops;
        for (uint256 i = 0; i < L; i++) {
            bytes16 x = _start(k, i);
            for (uint256 j = 0; j < 15; j++) {
                x = _f(k, i, j, x);
            }
            tops = abi.encodePacked(tops, x);
        }
        bytes16 root = bytes16(keccak256(abi.encodePacked(k.pkSeed, _adrs(k.leaf, 17, 0, 0), tops)));
        k.pk = keccak256(abi.encodePacked("ESHRINCS_WOTS_PK_V1", k.leaf, k.pkSeed, root));
    }

    function _digit(bytes32 h, uint256 i) internal pure returns (uint256) {
        return (uint256(h) >> (252 - 4 * i)) & 15;
    }

    function _sign(Key memory k, bytes32 txHash, bytes32 currPk) internal pure returns (bytes memory sig) {
        bytes memory bound = abi.encodePacked(bytes1(0x00), bytes1(0x0b), "ESHRINCS_V1", txHash);
        bytes16 r = bytes16(keccak256(abi.encodePacked(k.skPrf, ~bytes16(0), k.pkSeed, k.leaf, bound)));
        bytes32 digest = keccak256(abi.encodePacked(r, k.pkSeed, bytes16(currPk), k.leaf, bound));
        bytes32 h;
        uint16 ctr;
        for (;; ctr++) {
            h = keccak256(abi.encodePacked(k.pkSeed, _adrs(k.leaf, 22, 0, 0), digest, ctr));
            uint256 sum;
            for (uint256 i = 0; i < L; i++) {
                sum += _digit(h, i);
            }
            if (sum == TARGET) break;
        }
        sig = abi.encodePacked(k.pkSeed, r, ctr);
        for (uint256 i = 0; i < L; i++) {
            bytes16 x = _start(k, i);
            uint256 d = _digit(h, i);
            for (uint256 j = 0; j < d; j++) {
                x = _f(k, i, j, x);
            }
            sig = abi.encodePacked(sig, x);
        }
    }
}
