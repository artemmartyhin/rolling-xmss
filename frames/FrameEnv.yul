// SPDX-License-Identifier: MIT
//
// FrameEnv: the opcodes of EIP-8141 (frame transactions) behind an ordinary call, for accounts written
// in Solidity, which cannot emit them. Stateless, deployed once, used by any account.
//
//   STATICCALL with empty calldata, from the code of a VERIFY frame:
//     returns what that frame needs to decide, as 32-byte words followed by the signature bytes
//       0  signature hash of the transaction (TXPARAM 0x08)
//       1  approval scope this frame is allowed (FRAMEPARAM 0x06 of the current frame)
//       2  mode of the first frame after this one that is not a VERIFY frame ("the next frame")
//       3  its resolved target
//       4  1 if it is part of an atomic batch (its own flag, or the flag of the frame before it)
//       5  its execution gas limit
//       6  length of its data
//       7  first word of its data
//       8  mode of the last frame of the transaction
//       9  number of frames after the next frame
//      10  length of signature entry 0
//      11… the bytes of signature entry 0 (it must be of the ARBITRARY scheme)
//     Reverts if no such next frame exists.
//
//   DELEGATECALL with one byte of calldata, the scope:
//     APPROVE(scope) in the caller's context. Only the frame's target can approve, hence the delegate call.
//
// Opcode bytes and stack orders follow the Bogota frames devnet of ethereum/execution-specs
// (src/ethereum/forks/bogota/vm/instructions/frame.py). The EIP is a draft; if they change, this file does.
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

            if calldatasize() {
                // APPROVE pops offset, length, scope; it ends this call frame successfully
                verbatim_3i_0o(hex"aa", 0, 0, byte(0, calldataload(0)))
            }

            let current := txparam(0x0a)
            let count := txparam(0x09)
            let next := add(current, 1)
            // skip further VERIFY frames (mode 1): a sponsor's payment approval may sit between
            for {} lt(next, count) { next := add(next, 1) } {
                if iszero(eq(frameparam(next, 0x02), 1)) { break }
            }
            if iszero(lt(next, count)) { revert(0, 0) }

            mstore(0x000, txparam(0x08))
            mstore(0x020, frameparam(current, 0x06))
            mstore(0x040, frameparam(next, 0x02))
            mstore(0x060, frameparam(next, 0x00))
            mstore(0x080, or(frameparam(next, 0x07), frameparam(sub(next, 1), 0x07)))
            mstore(0x0a0, frameparam(next, 0x01))
            mstore(0x0c0, frameparam(next, 0x04))
            // FRAMEDATALOAD pops the offset first, then the frame index
            mstore(0x0e0, verbatim_2i_1o(hex"b1", 0, next))
            mstore(0x100, frameparam(sub(count, 1), 0x02))
            mstore(0x120, sub(sub(count, 1), next))
            // SIGPARAM pops the signature index first, then the parameter (0x03 = length, ARBITRARY only)
            let sigLength := verbatim_2i_1o(hex"b4", 0, 0x03)
            mstore(0x140, sigLength)
            // SIGDATACOPY pops memory offset, data offset, length, signature index
            verbatim_4i_0o(hex"b5", 0x160, 0, sigLength, 0)
            return(0, add(0x160, sigLength))
        }
    }
}
