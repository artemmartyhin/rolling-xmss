// SPDX-License-Identifier: MIT
//
// FrameEnv: the opcodes of EIP-8141 (frame transactions) behind an ordinary call, for accounts written
// in Solidity, which cannot emit them. Stateless, deployed once, used by any account.
//
//   STATICCALL with 64 bytes of calldata, `verifier | key`, from the code of a VERIFY frame:
//     returns what that frame needs to decide, as 32-byte words
//       0  1 if a proof frame of the transaction proves the claim (verifier, key, signature hash)
//       1  approval scope this frame is allowed (FRAMEPARAM 0x06 of the current frame)
//       2  mode of the first frame after this one that is not a VERIFY frame ("the next frame")
//       3  its resolved target
//       4  1 if it is part of an atomic batch (its own flag, or the flag of the frame before it)
//       5  its execution gas limit
//       6  its value
//       7  length of its data
//       8  first word of its data
//       9  mode of the last frame of the transaction
//      10  number of frames after the next frame
//     Reverts if no such next frame exists.
//
//   DELEGATECALL with one byte of calldata, the scope:
//     APPROVE(scope) in the caller's context. Only the frame's target can approve, hence the delegate call.
//
// Opcode bytes and stack orders follow the Bogota devnet of ethereum/execution-specs, branch
// devnets/bogota/3 (src/ethereum/forks/bogota/vm/instructions/frame.py). The EIP is a draft; if they
// change, this file does.
object "FrameEnv" {
    code {
        datacopy(0, dataoffset("runtime"), datasize("runtime"))
        return(0, datasize("runtime"))
    }
    object "runtime" {
        code {
            function txparam(p) -> v {
                v := verbatim_1i_1o(hex"b0", p)
            }
            // FRAMEPARAM pops the frame index first, then the parameter
            function frameparam(index, p) -> v {
                v := verbatim_2i_1o(hex"b3", index, p)
            }

            if eq(calldatasize(), 1) {
                // APPROVE pops offset, length, scope; it ends this call frame successfully
                verbatim_3i_0o(hex"aa", 0, 0, byte(0, calldataload(0)))
            }
            if iszero(eq(calldatasize(), 64)) { revert(0, 0) }

            let current := txparam(0x0a)
            let count := txparam(0x09)
            let next := add(current, 1)
            // skip further VERIFY frames (mode 1): a sponsor's payment approval may sit between
            for {} lt(next, count) { next := add(next, 1) } {
                if iszero(eq(frameparam(next, 0x02), 1)) { break }
            }
            if iszero(lt(next, count)) { revert(0, 0) }

            // HASCLAIM pops verifier, key, msg. The message of a transaction signature is the signature hash.
            mstore(0x000, verbatim_3i_1o(hex"b4", calldataload(0), calldataload(32), txparam(0x08)))
            mstore(0x020, frameparam(current, 0x06))
            mstore(0x040, frameparam(next, 0x02))
            mstore(0x060, frameparam(next, 0x00))
            mstore(0x080, or(frameparam(next, 0x07), frameparam(sub(next, 1), 0x07)))
            mstore(0x0a0, frameparam(next, 0x01))
            mstore(0x0c0, frameparam(next, 0x08))
            mstore(0x0e0, frameparam(next, 0x04))
            // FRAMEDATALOAD pops the offset first, then the frame index
            mstore(0x100, verbatim_2i_1o(hex"b1", 0, next))
            mstore(0x120, frameparam(sub(count, 1), 0x02))
            mstore(0x140, sub(sub(count, 1), next))
            return(0, 0x160)
        }
    }
}
