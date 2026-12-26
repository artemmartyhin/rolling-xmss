// SPDX-License-Identifier: MIT
//
// RollingAccountFramesOnly: the rolling one-time-key account as the sender of EIP-8141 frame transactions,
// with nothing else in it. No `execute`, no ERC-4337: an account that sends its own transactions needs
// neither. Experimental: the EIP is a draft.
//
// It is written in Yul because its VERIFY frame uses the frame opcodes directly. The public mempool rules
// of the EIP forbid a sender's VERIFY frame every call except a STATICCALL to a precompile, so an account
// cannot reach those opcodes through a helper contract the way RollingAccountFrames.sol does, and Solidity
// cannot emit them. Here the VERIFY frame reads one storage slot of the account, reads the transaction,
// tests for one claim and approves. The code contains no call of any kind, reads no other account and no
// block data, and never executes GAS (tools/frame_opcodes.py checks that on the built code).
//
// A transaction of this account:
//
//   frame 0      PROOF   to the verifier of everyday signatures, with the claim key of the tree in force
//   frame k      VERIFY  to this account, data `validateFrame()`
//   frame k+1    SENDER  to this account, data `roll(nextRoot)`: installs the next key
//   frame k+2..  SENDER  the calls themselves, made by the protocol with this account as the caller
//
// The VERIFY frame approves only if the roll frame is certain to take effect: a SENDER frame to this
// account that calls `roll` with one argument, carries no value, has at least 50,000 execution gas, is not
// part of an atomic batch, and the transaction has no ASSERT frames. VERIFY frames between the two are
// skipped, so a sponsor's payment approval can sit there. A signature that is accepted therefore always
// moves the account to the next key, whatever the calls after it do. The rules and the reasons for them
// are in frames/README.md; they are the rules of RollingAccountFrames.sol, and the same test runs both.
//
// Recovery has the same shape with the recovery verifier, `validateRecoveryFrame()` and
// `rollByRecovery(newRoot)`, and one more rule: the roll must be the last frame.
//
// Storage: slot 0 holds the root of the tree in force in its high 16 bytes and the transaction number in
// the low 16, as in RollingAccount.sol. The sizes are those of the parameter set l1 and are written into
// the code: 16-byte hash values and seed, trees of height 2, 2^20 one-time keys per seed, so 2^18 trees
// per epoch. Another parameter set needs those constants changed.
//
// Configuration: five words at the end of the runtime code, written by the constructor.
//   0  public seed, left-aligned
//   1  verifier of everyday signatures
//   2  the form of the claim key that verifier expects:
//      0  the hash that names the tree, for TSXMSSProofVerifier.sol:
//           keccak256(abi.encode(seed of the epoch, root, 2, number of the tree in its epoch))
//      1  the public key itself, for a verifier that takes one:
//           seed of the epoch (16 bytes) | root (16 bytes)
//         No such verifier exists in the specification this account is tested on, so with this value
//         only the key is tested (test/unit/RollingAccountFramesOnly.t.sol), not a transaction.
//   3  verifier of recovery signatures
//   4  claim key of the recovery key
//
// Constructor arguments, appended to the creation code as six words: root of tree 0, then the five
// configuration words.
//
// Opcode bytes and stack orders follow the Bogota devnet of ethereum/execution-specs, branch
// devnets/bogota/3 (src/ethereum/forks/bogota/vm/instructions/frame.py). If they change, this file does.
object "RollingAccountFramesOnly" {
    code {
        let size := datasize("runtime")
        let args := datasize("RollingAccountFramesOnly")
        if iszero(eq(sub(codesize(), args), 192)) { revert(0, 0) }
        codecopy(0, args, 32)
        sstore(0, shl(128, shr(128, mload(0))))
        datacopy(0, dataoffset("runtime"), size)
        codecopy(size, add(args, 32), 160)
        return(0, add(size, 160))
    }
    object "runtime" {
        code {
            if iszero(calldatasize()) { stop() } // plain ETH

            switch shr(224, calldataload(0))
            case 0x634b01e8 { validate(config(1), hotClaimKey(), 0x4cfb1e24, 0) } // validateFrame()
            case 0x5d228db7 { validate(config(3), config(4), 0x2b399c62, 1) } // validateRecoveryFrame()
            case 0x4cfb1e24 { install(0) } // roll(bytes32)
            case 0x2b399c62 { install(1) } // rollByRecovery(bytes32)
            case 0xcad46397 { // hotClaimKey()
                mstore(0, hotClaimKey())
                return(0, 32)
            }
            case 0xc4afd1ce { // recoveryClaimKey()
                mstore(0, config(4))
                return(0, 32)
            }
            case 0x6cb5322c { // keyState() returns (bytes32 root, uint64 nonce)
                let s := sload(0)
                mstore(0, shl(128, shr(128, s)))
                mstore(32, and(s, 0xffffffffffffffffffffffffffffffff))
                return(0, 64)
            }
            default { revert(0, 0) }

            function config(i) -> v {
                codecopy(0, add(sub(codesize(), 160), mul(i, 32)), 32)
                v := mload(0)
            }
            function txparam(p) -> v {
                v := verbatim_1i_1o(hex"b0", p)
            }
            // FRAMEPARAM pops the frame index first, then the parameter
            function frameparam(index, p) -> v {
                v := verbatim_2i_1o(hex"b3", index, p)
            }

            // Claim key of the tree in force, see "Configuration" above.
            function hotClaimKey() -> key {
                let s := sload(0)
                let nonce := and(s, 0xffffffffffffffffffffffffffffffff)
                let seed := config(0)
                // Each epoch of 2^18 trees has its own public seed: the account's for epoch 0, afterwards
                // a hash of it and the epoch number.
                let epoch := shr(18, nonce)
                if epoch {
                    mstore(0, seed)
                    mstore(16, shl(224, epoch))
                    seed := keccak256(0, 20)
                }
                seed := shl(128, shr(128, seed))
                switch config(2)
                case 1 { key := or(seed, shr(128, s)) }
                default {
                    mstore(0x00, seed)
                    mstore(0x20, shl(128, shr(128, s)))
                    mstore(0x40, 2)
                    mstore(0x60, and(nonce, 0x3ffff))
                    key := keccak256(0, 0x80)
                }
            }

            // Body of a VERIFY frame: approve if the transaction proves the claim over its signature hash
            // and the first frame after this one that is not a VERIFY frame is a roll certain to take
            // effect. Otherwise revert, which makes the transaction invalid.
            function validate(verifier, key, rollSelector, rollMustBeLast) {
                let current := txparam(0x0a)
                let count := txparam(0x09)
                let next := add(current, 1)
                for {} lt(next, count) { next := add(next, 1) } {
                    if iszero(eq(frameparam(next, 0x02), 1)) { break }
                }
                if iszero(lt(next, count)) { revert(0, 0) }

                // a SENDER frame to this account
                let sure := and(eq(frameparam(next, 0x02), 2), eq(frameparam(next, 0x00), address()))
                // outside any atomic batch: neither its own flag nor the flag of the frame before it
                sure := and(sure, iszero(or(frameparam(next, 0x07), frameparam(sub(next, 1), 0x07))))
                // with at least ROLL_GAS = 50,000 of execution gas and no value
                sure := and(sure, iszero(lt(frameparam(next, 0x01), 50000)))
                sure := and(sure, iszero(frameparam(next, 0x08)))
                // whose data is the roll selector and one word; FRAMEDATALOAD pops the offset first
                sure := and(sure, eq(frameparam(next, 0x04), 36))
                sure := and(sure, eq(shr(224, verbatim_2i_1o(hex"b1", 0, next)), rollSelector))
                // no ASSERT frames (mode 4): they form a suffix, so the last frame tells
                sure := and(sure, iszero(eq(frameparam(sub(count, 1), 0x02), 4)))
                if rollMustBeLast { sure := and(sure, eq(next, sub(count, 1))) }
                if iszero(sure) { revert(0, 0) }

                // HASCLAIM pops verifier, key, msg; the message of a transaction signature is its
                // signature hash
                if iszero(verbatim_3i_1o(hex"b4", verifier, key, txparam(0x08))) { revert(0, 0) }

                // everything this frame is allowed: execution, and payment unless a sponsor pays
                let scope := frameparam(current, 0x06)
                if iszero(and(scope, 2)) { revert(0, 0) }
                // APPROVE pops offset, length, scope; it ends the frame successfully
                verbatim_3i_0o(hex"aa", 0, 0, scope)
            }

            // Body of the roll frame: replace the key in force and count the transaction. Only the
            // account itself may call it, and in a frame transaction that is a SENDER frame, which the
            // protocol runs only after this account approved.
            function install(byRecovery) {
                if iszero(eq(caller(), address())) { revert(0, 0) }
                if or(callvalue(), iszero(eq(calldatasize(), 36))) { revert(0, 0) }
                let nonce := and(sload(0), 0xffffffffffffffffffffffffffffffff)
                let root := calldataload(4)
                sstore(0, or(shl(128, shr(128, root)), add(nonce, 1)))
                if byRecovery {
                    // event Recovered(uint64 indexed sequence, bytes32 newKey)
                    mstore(0, root)
                    log2(0, 32, 0x1479518bc9ccd9f9ccb68ee4df4d730aa47b3bc1ee3e5994801de46f43576e59, nonce)
                }
                stop()
            }
        }
    }
}
