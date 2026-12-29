// SPDX-License-Identifier: MIT
//
// RollingKeyAuthenticator: the rolling one-time key of this repository as a key type of the Keystore of
// EIP-8571. An authenticator there is a contract that answers one question, "which key signed?", with the
// id of the key; the Keystore then looks for the account's row under that id. This one answers for a key
// that may sign once, so it answers only for a transaction that also takes the key out of the Keystore.
//
// The key in force is a row of the account:
//
//     id = keccak256(abi.encode(seed, root, height, tree))
//
// which is the claim key of TSXMSSProofVerifier.sol, the name of one tree of one-time keys. A transaction:
//
//   frame 0      PROOF   to the proof verifier: the claim key, a zero message, seed | root | signature
//   frame k      VERIFY  to the account, data `auth` = this contract's address | the id
//   frame k+1    SENDER  to the Keystore, addSigner(next id, 0, authenticator): the row of the next tree
//   frame k+2    SENDER  to the Keystore, removeSigner(id): the row that has just signed
//   frame k+3..  SENDER  the calls themselves
//
// `authenticateTransaction` returns the id only if
//
//   * it runs in a VERIFY frame whose target is the sender of the transaction, so the rows the two
//     Keystore frames change are those of the account being authenticated;
//   * the transaction proves the claim (proof verifier, id, signature hash);
//   * the first frame after it that is not a VERIFY frame is a SENDER frame to the Keystore that calls
//     addSigner with an id that is neither zero nor the one that signed, a zero config (a full key, so the
//     removal that follows cannot fail for want of one) and a well-formed, nonzero authenticator;
//   * the frame after that is a SENDER frame to the Keystore that calls removeSigner(id);
//   * both carry no value, have at least FRAME_GAS of execution gas, and the first at least ROW_STATE_GAS
//     of state gas, which is what a new row is charged;
//   * neither is part of an atomic batch, and the transaction has no ASSERT frames, either of which could
//     undo them after the approval.
//
// These are the rules of RollingAccountFramesOnly.yul for its roll frame, applied to the two frames a key
// change takes in the Keystore. The signature hash covers every frame, so the next id is signed with the
// rest. The result: an accepted signature always removes the key that made it, whatever the calls after it
// do, and the account's code never hears of it.
//
// What it cannot check: that the account has no row under the next id already. `addSigner` would revert,
// then `removeSigner` would refuse to remove the last full key, and the key that signed would stay. Code in
// a Keystore call may not call the Keystore, so the signer has to keep its ids distinct, which a signer
// that derives each tree from its seed and the tree number does.
//
// `authenticate(hash, data)` returns zero. A signature of a bare hash is checked by a view call, which
// cannot remove a row, so a one-time key has no safe way to give one.
//
// The contract reads no storage, makes no call and never executes GAS: the conditions pull request 13031
// of ethereum/EIPs sets for code that runs in a Keystore call from the public mempool.
//
// Experimental: EIP-8571 and EIP-8141 are drafts.
//
// Configuration: two words at the end of the runtime code, the proof verifier and the Keystore.
// Constructor arguments: those two words, appended to the creation code.
//
// Opcode bytes and stack orders follow ethereum/execution-specs, branch devnets/bogota/3
// (src/ethereum/forks/bogota/vm/instructions/frame.py). If they change, this file does.
object "RollingKeyAuthenticator" {
    code {
        let size := datasize("runtime")
        let args := datasize("RollingKeyAuthenticator")
        if iszero(eq(sub(codesize(), args), 64)) { revert(0, 0) }
        datacopy(0, dataoffset("runtime"), size)
        codecopy(size, args, 64)
        return(0, add(size, 64))
    }
    object "runtime" {
        code {
            mstore(0, 0)
            // authenticateTransaction(bytes data), with `data` the 32 bytes of the id
            if eq(shr(224, calldataload(0)), 0x36121e23) {
                if and(eq(calldatasize(), 100), and(eq(calldataload(4), 0x20), eq(calldataload(36), 32))) {
                    let id := calldataload(68)
                    if signedAndRolled(id) { mstore(0, id) }
                }
            }
            // every other question, authenticate(bytes32,bytes) among them, is answered with zero
            return(0, 32)

            function config(i) -> v {
                codecopy(0x20, add(sub(codesize(), 64), mul(i, 32)), 32)
                v := mload(0x20)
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
            // A SENDER frame to the Keystore with `length` bytes of data that begin with `selector`,
            // no value, at least FRAME_GAS = 100,000 of execution gas, outside any atomic batch: neither
            // its own flag nor the flag of the frame before it.
            function keystoreFrame(index, keystore, length, selector) -> sure {
                sure := and(eq(frameparam(index, 0x02), 2), eq(frameparam(index, 0x00), keystore))
                sure := and(sure, iszero(or(frameparam(index, 0x07), frameparam(sub(index, 1), 0x07))))
                sure := and(sure, iszero(lt(frameparam(index, 0x01), 100000)))
                sure := and(sure, iszero(frameparam(index, 0x08)))
                sure := and(sure, eq(frameparam(index, 0x04), length))
                sure := and(sure, eq(shr(224, frameword(index, 0)), selector))
            }

            function signedAndRolled(id) -> yes {
                let current := txparam(0x0a)
                let count := txparam(0x09)

                // in the sender's own VERIFY frame
                if iszero(and(eq(frameparam(current, 0x02), 1), eq(frameparam(current, 0x00), txparam(0x02)))) {
                    leave
                }

                // the first frame after this one that is not a VERIFY frame, and the one behind it
                let add_ := add(current, 1)
                for {} lt(add_, count) { add_ := add(add_, 1) } {
                    if iszero(eq(frameparam(add_, 0x02), 1)) { break }
                }
                let remove := add(add_, 1)
                if iszero(lt(remove, count)) { leave }

                let keystore := config(1)

                // addSigner(bytes32 id, bytes12 config, address authenticator)
                let sure := keystoreFrame(add_, keystore, 100, 0x994a1d77)
                // the state gas of one new row: ROW_STATE_GAS
                sure := and(sure, iszero(lt(frameparam(add_, 0x09), ROW_STATE_GAS())))
                let next := frameword(add_, 4)
                sure := and(sure, iszero(or(iszero(next), eq(next, id))))
                sure := and(sure, iszero(frameword(add_, 36)))
                let authenticator := frameword(add_, 68)
                sure := and(sure, iszero(or(iszero(authenticator), shr(160, authenticator))))

                // removeSigner(bytes32 id)
                sure := and(sure, keystoreFrame(remove, keystore, 36, 0x8cc6f44c))
                sure := and(sure, eq(frameword(remove, 4), id))

                // no ASSERT frames (mode 4): they form a suffix, so the last frame tells
                sure := and(sure, iszero(eq(frameparam(sub(count, 1), 0x02), 4)))
                if iszero(sure) { leave }

                // HASCLAIM pops verifier, key, msg; the message of a transaction signature is its
                // signature hash
                yes := verbatim_3i_1o(hex"b4", config(0), id, txparam(0x08))
            }

            function ROW_STATE_GAS() -> v { v := 97920 }
        }
    }
}
