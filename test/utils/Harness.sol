// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {WOTSPlus} from "src/reference/WOTSPlus.sol";
import {XMSS} from "src/reference/XMSS.sol";

/// @dev External wrappers so tests can pass `bytes calldata` into the libraries and measure gas per call.
contract WotsHarness {
    function pkFromSig(bytes32 pubSeed, uint32 leaf, bytes32 msgHash, bytes calldata sig)
        external
        pure
        returns (bytes32)
    {
        return WOTSPlus.pkFromSig(pubSeed, leaf, msgHash, sig);
    }

    function verify(bytes32 pubSeed, uint32 leaf, bytes32 pkHash, bytes32 msgHash, bytes calldata sig)
        external
        pure
        returns (bool)
    {
        return WOTSPlus.verify(pubSeed, leaf, pkHash, msgHash, sig);
    }

    function digits(bytes32 msgHash) external pure returns (uint8[67] memory) {
        return WOTSPlus.digits(msgHash);
    }
}

contract XmssHarness {
    function rootFromSig(bytes32 pubSeed, uint32 height, bytes32 msgHash, bytes calldata sig)
        external
        pure
        returns (uint32, bytes32)
    {
        return XMSS.rootFromSig(pubSeed, height, msgHash, sig);
    }

    function verify(bytes32 pubSeed, uint32 height, bytes32 root, bytes32 msgHash, bytes calldata sig)
        external
        pure
        returns (bool, uint32)
    {
        return XMSS.verify(pubSeed, height, root, msgHash, sig);
    }
}
