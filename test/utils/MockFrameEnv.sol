// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// Stand-in for frames/FrameEnv.yul in a local EVM, which has no frame opcodes. It answers the
/// STATICCALL with what a test stored, and on the DELEGATECALL records the approved scope in the calling
/// account's storage instead of executing APPROVE. It tests the account's decisions, not the opcodes.
contract MockFrameEnv {
    /// Slot, in the account's storage, where the approved scope plus one is recorded.
    bytes32 public constant APPROVED_SLOT = keccak256("mock.frame.approved");

    bytes internal _answer;
    bool internal _noFrame;

    struct View {
        bytes32 sigHash;
        uint256 scope;
        uint256 mode;
        address target;
        bool atomic;
        uint256 gasLimit;
        bytes data;
        uint256 lastMode;
        uint256 framesAfter;
        bytes sig;
    }

    function set(View calldata v) external {
        _noFrame = false;
        _answer = abi.encodePacked(
            abi.encode(v.sigHash, v.scope, v.mode, v.target, v.atomic, v.gasLimit),
            abi.encode(v.data.length, v.data.length >= 32 ? bytes32(v.data[:32]) : bytes32(v.data)),
            abi.encode(v.lastMode, v.framesAfter, v.sig.length),
            v.sig
        );
    }

    /// Behave as outside a frame transaction: the real contract halts there.
    function setNoFrame() external {
        _noFrame = true;
    }

    fallback() external {
        if (msg.data.length == 1) {
            bytes32 slot = APPROVED_SLOT;
            uint256 scope = uint8(msg.data[0]);
            assembly {
                sstore(slot, add(scope, 1))
            }
            return;
        }
        require(!_noFrame, "not a frame transaction");
        bytes memory a = _answer;
        assembly {
            return(add(a, 32), mload(a))
        }
    }
}
