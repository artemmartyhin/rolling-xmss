// SPDX-License-Identifier: MIT
//
// KeystoreWallet: the smallest account that keeps its keys in the Keystore of EIP-8571. It is the wallet
// of "Example 5: Wallet with Its Keys in the Keystore", which pull request 13031 of ethereum/EIPs adds to
// EIP-8141:
//
//     id, config = STATICCALL(KEYSTORE, authenticateTransaction(ADDRESS, frame.data))
//     require(id != 0 and config == 0)
//     APPROVE(the scope the frame allows)
//
// It knows nothing about key types. The data of its VERIFY frame is `auth`, the address of an
// authenticator followed by what that authenticator expects, and it passes those bytes on unread. It is in
// this repository to show that a one-time key which rolls in every transaction needs no code of its own in
// the account: everything about the key is in RollingKeyAuthenticator.yul.
//
// Experimental. EIP-8571 and EIP-8141 are drafts, and the default account that would do this natively
// (pull request 13025) is not in the specification this is tested on.
//
// It approves only in the call the protocol makes to it. An authenticator named by a transaction runs
// before the sender is authenticated and could call the wallet back; EIP-8141 advises this check.
//
// Configuration: one word at the end of the runtime code, the address of the Keystore. Constructor
// argument: that word, appended to the creation code.
//
// Opcode bytes and stack orders follow ethereum/execution-specs, branch devnets/bogota/3.
object "KeystoreWallet" {
    code {
        let size := datasize("runtime")
        let args := datasize("KeystoreWallet")
        if iszero(eq(sub(codesize(), args), 32)) { revert(0, 0) }
        datacopy(0, dataoffset("runtime"), size)
        codecopy(size, args, 32)
        return(0, add(size, 32))
    }
    object "runtime" {
        code {
            if iszero(calldatasize()) { stop() } // plain ETH

            // ENTRY_POINT, the caller of a VERIFY frame
            if iszero(eq(caller(), 0xaa)) { revert(0, 0) }

            codecopy(0, sub(codesize(), 32), 32)
            let keystore := mload(0)

            // authenticateTransaction(address account, bytes auth), with the frame's data as `auth`
            let length := calldatasize()
            mstore(0, shl(224, 0xf3971b05))
            mstore(4, address())
            mstore(36, 0x40)
            mstore(68, length)
            calldatacopy(100, 0, length)
            let padded := and(add(length, 31), not(31))
            mstore(add(100, length), 0)
            if iszero(staticcall(gas(), keystore, 0, add(100, padded), 0, 64)) { revert(0, 0) }
            if lt(returndatasize(), 64) { revert(0, 0) }
            // a full key signed: the id is not zero and the row's config is
            if or(iszero(mload(0)), mload(32)) { revert(0, 0) }

            // TXPARAM 0x0a is the index of the current frame, FRAMEPARAM 0x06 the scope it may approve;
            // FRAMEPARAM pops the frame index first. APPROVE pops offset, length, scope and ends the frame.
            let scope := verbatim_2i_1o(hex"b3", verbatim_1i_1o(hex"b0", 0x0a), 0x06)
            verbatim_3i_0o(hex"aa", 0, 0, scope)
        }
    }
}
