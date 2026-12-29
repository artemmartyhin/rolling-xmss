// SPDX-License-Identifier: MIT
//
// RollingSlotAuthenticator: the rolling one-time key of this repository as a key type of the Keystore of
// EIP-8571, with the key in force kept by the authenticator and not by the Keystore.
//
// RollingKeyAuthenticator.yul, next to this file, keeps the key in the Keystore: every key is a row, a row
// is filed under its id, so every transaction pays for a new storage slot. Here the account has one row
// that never changes,
//
//     id | config 0 | this contract
//
// and the id is a name the account chose for its chain of one-time keys. The key in force is one word in
// this contract's storage, at keccak256(account || id): the claim key of TSXMSSProofVerifier.sol,
//
//     key = keccak256(abi.encode(seed, root, height, tree))
//
// A transaction replaces that word in place. The Keystore is the reference implementation, unchanged, and
// it is not written to at all. A transaction:
//
//   frame 0      PROOF   to the proof verifier: the key, a zero message, seed | root | signature
//   frame k      VERIFY  to the account, data `auth` = this contract's address | the id
//   frame k+1    SENDER  to this contract, roll(id, next key)
//   frame k+2..  SENDER  the calls themselves
//
// `authenticateTransaction` returns the id only if
//
//   * it runs in a VERIFY frame whose target is the sender of the transaction, so the word the roll frame
//     writes is that of the account being authenticated;
//   * the sender has a key under the id, and the transaction proves the claim (proof verifier, that key,
//     signature hash);
//   * the first frame after it that is not a VERIFY frame is a SENDER frame to this contract that calls
//     roll(id, next) with a next key that is neither zero nor the one that signed;
//   * that frame carries no value, has at least ROLL_GAS = 50,000 of execution gas, and is not part of an
//     atomic batch, and the transaction has no ASSERT frames, either of which could undo it after the
//     approval.
//
// These are the rules of RollingAccountFramesOnly.yul for its roll frame. The signature hash covers every
// frame, so the next key is signed with the rest. The result is the property the account has: an accepted
// signature always replaces the key that made it, whatever the calls after it do, and the account's code
// never hears of it.
//
// `roll(id, next)` writes the caller's own word and nothing else, so an account can only ever change its
// own keys. It is also how an account sets its first key. A zero `next` ends the chain: the row stays in
// the Keystore and this contract answers for it no more.
//
// `authenticate(hash, data)` returns zero. A signature of a bare hash is checked by a view call, which
// cannot replace a key, so a one-time key has no safe way to give one.
//
// What it costs in rules: this contract reads its own storage inside a Keystore call. Pull request 13031
// of ethereum/EIPs lets only the Keystore read storage there, so by that text a transaction of this key
// type is not carried by the public mempool. The word it reads is at keccak256(sender || id), which is
// the form ERC-7562 calls storage associated with the sender. It makes no call and never executes GAS.
//
// Experimental: EIP-8571 and EIP-8141 are drafts.
//
// Configuration: one word at the end of the runtime code, the proof verifier.
// Constructor argument: that word, appended to the creation code.
//
// Opcode bytes and stack orders follow ethereum/execution-specs, branch devnets/bogota/3
// (src/ethereum/forks/bogota/vm/instructions/frame.py). If they change, this file does.
object "RollingSlotAuthenticator" {
    code {
        let size := datasize("runtime")
        let args := datasize("RollingSlotAuthenticator")
        if iszero(eq(sub(codesize(), args), 32)) { revert(0, 0) }
        datacopy(0, dataoffset("runtime"), size)
        codecopy(size, args, 32)
        return(0, add(size, 32))
    }
    object "runtime" {
        code {
            switch shr(224, calldataload(0))
            // authenticateTransaction(bytes data), with `data` the 32 bytes of the id
            case 0x36121e23 {
                let answer := 0
                if and(eq(calldatasize(), 100), and(eq(calldataload(4), 0x20), eq(calldataload(36), 32))) {
                    let id := calldataload(68)
                    if signedAndRolled(id) { answer := id }
                }
                mstore(0, answer)
                return(0, 32)
            }
            // roll(bytes32 id, bytes32 next): the caller replaces its own key
            case 0x048da106 {
                if or(callvalue(), iszero(eq(calldatasize(), 68))) { revert(0, 0) }
                let id := calldataload(4)
                let next := calldataload(36)
                sstore(slot(caller(), id), next)
                // event KeyRolled(address indexed account, bytes32 indexed id, bytes32 key)
                mstore(0, next)
                log3(0, 32, 0x7d2bedc50f08487c8e2f29d54625c92b83afeedddbd02b750fb85af0cc303285, caller(), id)
                stop()
            }
            // keyOf(address account, bytes32 id): the key in force, zero if there is none
            case 0x5c944df8 {
                if iszero(eq(calldatasize(), 68)) { revert(0, 0) }
                let account := calldataload(4)
                if shr(160, account) { revert(0, 0) }
                mstore(0, sload(slot(account, calldataload(36))))
                return(0, 32)
            }
            // every other question, authenticate(bytes32,bytes) among them, is answered with zero
            default {
                mstore(0, 0)
                return(0, 32)
            }

            // Where the key of `account` under `id` is kept: keccak256(account || id).
            function slot(account, id) -> s {
                mstore(0, account)
                mstore(0x20, id)
                s := keccak256(0, 0x40)
            }
            function verifier() -> v {
                codecopy(0, sub(codesize(), 32), 32)
                v := mload(0)
            }
            function txparam(p) -> v {
                v := verbatim_1i_1o(hex"b0", p)
            }
            // FRAMEPARAM pops the frame index first, then the parameter
            function frameparam(index, p) -> v {
                v := verbatim_2i_1o(hex"b3", index, p)
            }
            // FRAMEDATALOAD pops the offset first, then the frame index
            function frameword(index, offset) -> v {
                v := verbatim_2i_1o(hex"b1", offset, index)
            }

            function signedAndRolled(id) -> yes {
                let current := txparam(0x0a)
                let count := txparam(0x09)
                let sender := txparam(0x02)

                // in the sender's own VERIFY frame
                if iszero(and(eq(frameparam(current, 0x02), 1), eq(frameparam(current, 0x00), sender))) {
                    leave
                }

                // the key in force
                let key := sload(slot(sender, id))
                if iszero(key) { leave }

                // the first frame after this one that is not a VERIFY frame
                let roll := add(current, 1)
                for {} lt(roll, count) { roll := add(roll, 1) } {
                    if iszero(eq(frameparam(roll, 0x02), 1)) { break }
                }
                if iszero(lt(roll, count)) { leave }

                // a SENDER frame to this contract
                let sure := and(eq(frameparam(roll, 0x02), 2), eq(frameparam(roll, 0x00), address()))
                // outside any atomic batch: neither its own flag nor the flag of the frame before it
                sure := and(sure, iszero(or(frameparam(roll, 0x07), frameparam(sub(roll, 1), 0x07))))
                // with at least ROLL_GAS = 50,000 of execution gas and no value
                sure := and(sure, iszero(lt(frameparam(roll, 0x01), 50000)))
                sure := and(sure, iszero(frameparam(roll, 0x08)))
                // that calls roll(id, next) with a next key that is neither zero nor the one that signed
                sure := and(sure, eq(frameparam(roll, 0x04), 68))
                sure := and(sure, eq(shr(224, frameword(roll, 0)), 0x048da106))
                sure := and(sure, eq(frameword(roll, 4), id))
                let next := frameword(roll, 36)
                sure := and(sure, iszero(or(iszero(next), eq(next, key))))
                // no ASSERT frames (mode 4): they form a suffix, so the last frame tells
                sure := and(sure, iszero(eq(frameparam(sub(count, 1), 0x02), 4)))
                if iszero(sure) { leave }

                // HASCLAIM pops verifier, key, msg; the message of a transaction signature is its
                // signature hash
                yes := verbatim_3i_1o(hex"b4", verifier(), key, txparam(0x08))
            }
        }
    }
}
