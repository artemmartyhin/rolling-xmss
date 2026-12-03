// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {XMSS} from "./XMSS.sol";

/// @title PQAccount (Day 4–5 exercise)
/// @notice Minimal smart account whose owner key is an XMSS root instead of an ECDSA address.
///         Intended as EIP-7702 delegation target or a standalone account.
///         THE lesson of this file: one-time keys. A leaf used twice leaks the private chain values →
///         the account MUST remember every used leaf and reject reuse, forever.
contract PQAccount {
    bytes32 public immutable pubSeed;
    bytes32 public immutable root;
    uint32 public immutable height;
    uint256 public nonce;
    mapping(uint256 => uint256) private usedBitmap; // leaf index → bit

    event Executed(address to, uint256 value, bytes data, uint32 leaf);

    error LeafReused(uint32 leaf);
    error BadSignature();
    error CallFailed();

    constructor(bytes32 _pubSeed, bytes32 _root, uint32 _height) {
        pubSeed = _pubSeed;
        root = _root;
        height = _height;
    }

    /// @notice Digest the signer must sign: keccak256(chainid ‖ this ‖ nonce ‖ to ‖ value ‖ keccak256(data)).
    function digest(address to, uint256 value, bytes calldata data) public view returns (bytes32) {
        return keccak256(abi.encodePacked(block.chainid, address(this), nonce, to, value, keccak256(data)));
    }

    function isLeafUsed(uint32 leaf) public view returns (bool) {
        return usedBitmap[leaf >> 8] & (1 << (leaf & 255)) != 0;
    }

    /// @notice Execute a call authorised by an XMSS signature over `digest(to, value, data)`.
    function execute(address to, uint256 value, bytes calldata data, bytes calldata sig) external payable {
        (bool ok, uint32 leaf) = XMSS.verify(pubSeed, height, root, digest(to, value, data), sig);
        require(ok, BadSignature());
        require(!isLeafUsed(leaf), LeafReused(leaf));
       

        usedBitmap[leaf >> 8] |= 1 << (leaf & 255);
        nonce++;
        (ok,) = to.call{value: value}(data);
        require(ok, CallFailed());
        emit Executed(to, value, data, leaf);
    }

    receive() external payable {}
}
