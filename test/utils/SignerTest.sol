// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Recorded} from "test/utils/Recorded.sol";
import {TSXMSS} from "src/libraries/TSXMSS.sol";

/// @title SignerTest
/// @notice Base for tests that need real signatures: calls the Rust signer through FFI.
/// @dev Build the signer first: `cd signer && cargo build --release`.
abstract contract SignerTest is Recorded {
    string internal constant SIGNER = "signer/target/release/signer";
    /// @dev Secret seed of the hot signer.
    bytes32 internal constant SK = keccak256("test-sk");
    /// @dev Secret seed of the cold recovery signer. Unrelated to SK: whoever steals the hot seed must
    ///      not get the recovery keys with it.
    bytes32 internal constant SK_COLD = keccak256("test-sk-cold");
    bytes32 internal constant PS = keccak256("test-pub");
    /// @dev The gas floor the measured direct calls sign, in the low bits of the word with the next root:
    ///      nonzero, so that those transactions carry the bytes a real one carries.
    uint256 internal constant FLOOR = 50_000;

    /// @dev The first SEED_LEN bytes of PS, as the signer CLI expects them.
    function _seed() internal pure returns (bytes memory b) {
        b = new bytes(TSXMSS.SEED_LEN);
        for (uint256 i = 0; i < b.length; i++) {
            b[i] = PS[i];
        }
    }

    /// @dev `signer <cmd> SK <pubSeed> <h> <x> [msgHash]` with the hot secret seed.
    function _signer(string memory cmd, bytes memory pubSeed, uint256 h, uint256 x, bytes32 msgHash, bool withMsg)
        internal
        returns (bytes memory)
    {
        return _signerWith(SK, cmd, pubSeed, h, x, msgHash, withMsg);
    }

    /// @dev `signer <cmd> <sk> <pubSeed> <h> <x> [msgHash]`, returns what the signer printed.
    function _signerWith(
        bytes32 sk,
        string memory cmd,
        bytes memory pubSeed,
        uint256 h,
        uint256 x,
        bytes32 msgHash,
        bool withMsg
    ) internal returns (bytes memory) {
        string[] memory a = new string[](withMsg ? 7 : 6);
        a[0] = SIGNER;
        a[1] = cmd;
        a[2] = vm.toString(sk);
        a[3] = vm.toString(pubSeed);
        a[4] = vm.toString(h);
        a[5] = vm.toString(x);
        if (withMsg) a[6] = vm.toString(msgHash);
        return vm.ffi(a);
    }

    /// @dev Root of TS-XMSS tree number `tree` of height `h`, left-aligned.
    function _tsRoot(uint256 h, uint256 tree) internal returns (bytes32) {
        return bytes32(_signer("ts-root", _seed(), h, tree, 0, false));
    }

    /// @dev TS-XMSS signature of `msgHash` with global leaf index `leaf`, tree height `h`.
    function _tsSign(uint256 h, uint256 leaf, bytes32 msgHash) internal returns (bytes memory) {
        return _signer("ts-sign", _seed(), h, leaf, msgHash, true);
    }

    /// @dev Same as _tsRoot, for the keys of secret seed `sk`.
    function _tsRootWith(bytes32 sk, uint256 h, uint256 tree) internal returns (bytes32) {
        return bytes32(_signerWith(sk, "ts-root", _seed(), h, tree, 0, false));
    }

    /// @dev Same as _tsSign, with the keys of secret seed `sk`.
    function _tsSignWith(bytes32 sk, uint256 h, uint256 leaf, bytes32 msgHash) internal returns (bytes memory) {
        return _signerWith(sk, "ts-sign", _seed(), h, leaf, msgHash, true);
    }

    /// @dev FORS recovery key of the cold secret seed, left-aligned.
    function _forsKey() internal returns (bytes32) {
        return _forsKeyOf(SK_COLD);
    }

    /// @dev FORS recovery key of secret seed `sk` under the test's public seed.
    function _forsKeyOf(bytes32 sk) internal returns (bytes32) {
        string[] memory a = new string[](4);
        a[0] = SIGNER;
        a[1] = "fors-pk";
        a[2] = vm.toString(sk);
        a[3] = vm.toString(_seed());
        return bytes32(vm.ffi(a));
    }

    /// @dev FORS signature of `msgHash` with the cold secret seed. No leaf, no counter: it needs no state.
    function _forsSign(bytes32 msgHash) internal returns (bytes memory) {
        return _forsSignWith(SK_COLD, msgHash);
    }

    /// @dev FORS signature of `msgHash` with secret seed `sk`.
    function _forsSignWith(bytes32 sk, bytes32 msgHash) internal returns (bytes memory) {
        string[] memory a = new string[](5);
        a[0] = SIGNER;
        a[1] = "fors-sign";
        a[2] = vm.toString(sk);
        a[3] = vm.toString(_seed());
        a[4] = vm.toString(msgHash);
        return vm.ffi(a);
    }

    /// @dev Secret seed and public seed (SEED_LEN bytes) of epoch `epoch` of the hot keys.
    function _epochKeys(uint256 epoch) internal returns (bytes32 sk, bytes memory seed) {
        string[] memory a = new string[](5);
        a[0] = SIGNER;
        a[1] = "ts-epoch";
        a[2] = vm.toString(SK);
        a[3] = vm.toString(_seed());
        a[4] = vm.toString(epoch);
        bytes32 word;
        (sk, word) = abi.decode(vm.ffi(a), (bytes32, bytes32));
        seed = new bytes(TSXMSS.SEED_LEN);
        for (uint256 i = 0; i < seed.length; i++) {
            seed[i] = word[i];
        }
    }

    /// @dev Gas of the last top-level call as a whole transaction (21000 base and calldata included;
    ///      forge isolates top-level calls). Second word of vm.lastCallGas(), decoded by hand.
    ///      In Foundry 1.8.1, which CI is fixed to, that word is what a receipt would say: gas after
    ///      refunds, state gas of the Amsterdam rules included. Foundry 1.11.0 returns gas before refunds
    ///      there, which is 2,800 more for every `handleOps` (the EntryPoint's reentrancy guard) and would
    ///      not be what the transaction pays. Do not move to a later version without changing this reader.
    function _lastTxGas() internal view returns (uint256 used) {
        (bool ok, bytes memory r) = address(vm).staticcall(abi.encodeWithSignature("lastCallGas()"));
        require(ok && r.length >= 64, "lastCallGas");
        assembly ("memory-safe") {
            used := mload(add(r, 64))
        }
    }

    /// @dev Standard calldata price: 4 gas per zero byte, 16 per non-zero byte.
    function _calldataGas(bytes memory cd) internal pure returns (uint256 g) {
        for (uint256 i = 0; i < cd.length; i++) {
            g += cd[i] == 0 ? 4 : 16;
        }
    }
}
