// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// Stand-in for frames/FrameEnv.yul in a local EVM, which has no frame opcodes. It answers the
/// STATICCALL with what a test stored, and on the DELEGATECALL records the approved scope in the calling
/// account's storage instead of executing APPROVE. It tests the account's decisions, not the opcodes.
///
/// The transaction a test describes has one proof frame. The stand-in answers the claim question as the
/// protocol does: the claim holds when it names that frame's verifier and key and the verifier, called
/// with `key | signature hash | proof`, succeeds.
contract MockFrameEnv {
    /// Slot, in the account's storage, where the approved scope plus one is recorded.
    bytes32 public constant APPROVED_SLOT = keccak256("mock.frame.approved");

    View internal _tx;
    bool internal _noFrame;

    struct View {
        bytes32 sigHash;
        // the proof frame
        address verifier;
        bytes32 key;
        bytes proof;
        // the VERIFY frame
        uint256 scope;
        // the frame after it
        uint256 mode;
        address target;
        bool atomic;
        uint256 gasLimit;
        uint256 value;
        bytes data;
        // the rest of the transaction
        uint256 lastMode;
        uint256 framesAfter;
    }

    function set(View calldata v) external {
        _noFrame = false;
        _tx = v;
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
        require(!_noFrame && msg.data.length == 64, "not a frame transaction");
        (address verifier, bytes32 key) = abi.decode(msg.data, (address, bytes32));
        View memory v = _tx;
        bool proved;
        if (verifier == v.verifier && key == v.key) {
            (proved,) = verifier.staticcall(abi.encodePacked(key, v.sigHash, v.proof));
        }
        bytes memory a = abi.encode(
            proved,
            v.scope,
            v.mode,
            v.target,
            v.atomic,
            v.gasLimit,
            v.value,
            v.data.length,
            bytes32(v.data),
            v.lastMode,
            v.framesAfter
        );
        assembly {
            return(add(a, 32), mload(a))
        }
    }
}
