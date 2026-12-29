"""Do the contracts that run in a sender's VERIFY frame contain an opcode the public mempool of EIP-8141 forbids?

    python tools/frame_opcodes.py

The mempool rules of the EIP reject a transaction whose sender, in its VERIFY frame, makes a call other
than a STATICCALL to a precompile, reads the balance or code of an account, reads block data, or executes
GAS anywhere but in front of such a STATICCALL. This reads the runtime code of
RollingAccountFramesOnly, as built into frames/fixture.json, instruction by instruction and fails if one of
those opcodes is in it at all. Code that does not contain an opcode cannot
execute it, in a VERIFY frame or anywhere else, so no trace of a particular transaction is needed.

The walk skips the operands of PUSH instructions, and a jump cannot land inside an operand, so nothing
executable is missed. The five configuration words at the end of the code are data and are left out.

Two rules are not opcodes and are not checked here. The account reads only its own storage: without a
call it has no way to read another. It never reads FRAMEPARAM 0x0A, the execution gas used: the parameters
it reads are written as constants in frames/RollingAccountFramesOnly.yul.

The same walk covers the contracts of frames/keystore/, built into frames/keystore/fixture.json,
against the rules pull request 13031 of ethereum/EIPs proposes for a wallet that keeps its keys in the
Keystore of EIP-8571. That text is not merged, so this part checks a proposal:

  KeystoreWallet           may make one call, a STATICCALL to the Keystore, with GAS directly in front of it
                           and nowhere else. That the call goes to the Keystore, about the account itself,
                           is in the six lines of the source and is not checked here.
  RollingKeyAuthenticator  runs inside that call, where only the Keystore may read storage: none of the
                           opcodes above, and no SLOAD.
  RollingSlotAuthenticator runs inside that call too and keeps the key in its own storage, so that text
                           does not admit it. Checked here: none of the opcodes above, so it cannot call
                           or read another account, and two SLOADs, one for validation and one for the
                           view `keyOf`. That each reads keccak256(account || id) is in the source.
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FORBIDDEN = {
    0xF0: "CREATE", 0xF1: "CALL", 0xF2: "CALLCODE", 0xF4: "DELEGATECALL", 0xF5: "CREATE2",
    0xFA: "STATICCALL", 0xFF: "SELFDESTRUCT",
    0x31: "BALANCE", 0x47: "SELFBALANCE", 0x3B: "EXTCODESIZE", 0x3C: "EXTCODECOPY", 0x3F: "EXTCODEHASH",
    0x3A: "GASPRICE", 0x40: "BLOCKHASH", 0x41: "COINBASE", 0x42: "TIMESTAMP", 0x43: "NUMBER",
    0x44: "PREVRANDAO", 0x45: "GASLIMIT", 0x48: "BASEFEE", 0x4A: "BLOBBASEFEE", 0x4B: "SLOTNUM",
    0x5A: "GAS",
}  # STATICCALL and GAS are allowed around a precompile call; the account has no use for one
FRAME = {0xAA: "APPROVE", 0xB0: "TXPARAM", 0xB1: "FRAMEDATALOAD", 0xB3: "FRAMEPARAM", 0xB4: "HASCLAIM"}
CONFIG_BYTES = 5 * 32
SLOAD = {0x54: "SLOAD"}


def instructions(code):
    """Count the opcodes of `code`, skipping PUSH operands."""
    seen, i = {}, 0
    while i < len(code):
        op = code[i]
        seen[op] = seen.get(op, 0) + 1
        i += 1 + (op - 0x5F if 0x60 <= op <= 0x7F else 0)
    return seen


def report(name, code, forbidden=FORBIDDEN, label="forbidden in a sender's VERIFY frame"):
    seen = instructions(code)
    found = {forbidden[op]: n for op, n in sorted(seen.items()) if op in forbidden}
    print(f"{name}: {len(code):,} bytes of code, {sum(seen.values()):,} instructions")
    print("  frame opcodes:", ", ".join(f"{FRAME[op]} x{seen[op]}" for op in FRAME if op in seen) or "none")
    print(f"  {label}:", ", ".join(f"{k} x{n}" for k, n in found.items()) or "none")
    return found


def main():
    fixture = json.load(open(os.path.join(ROOT, "frames", "fixture.json"), encoding="utf-8"))
    only = bytes.fromhex(fixture["framesOnlyCode"][2:])
    if not only:
        sys.exit("frames/fixture.json holds no frames-only account: it is built for the parameter set l1")
    found = report("RollingAccountFramesOnly", only[:-CONFIG_BYTES])
    if found:
        sys.exit("RollingAccountFramesOnly would be rejected by the public mempool")

    keystore = json.load(open(os.path.join(ROOT, "frames", "keystore", "fixture.json"), encoding="utf-8"))
    authenticator = bytes.fromhex(keystore["authenticatorCode"][2:])[: -2 * 32]
    if report("RollingKeyAuthenticator", authenticator, {**FORBIDDEN, **SLOAD}):
        sys.exit("RollingKeyAuthenticator does what code in a Keystore call may not")
    slot = bytes.fromhex(keystore["slotAuthenticatorCode"][2:])[:-32]
    if report("RollingSlotAuthenticator", slot, label="forbidden in a Keystore call, storage reads aside"):
        sys.exit("RollingSlotAuthenticator does more in a Keystore call than read storage")
    reads = instructions(slot).get(0x54, 0)
    print(f"  SLOAD x{reads}: its own storage, which pull request 13031 does not let an authenticator read")
    if reads != 2:
        sys.exit("RollingSlotAuthenticator reads storage in more places than validation and keyOf")
    wallet = bytes.fromhex(keystore["walletCode"][2:])[:-32]
    found = report("KeystoreWallet", wallet, label="calls, reads of other accounts and of the block, GAS")
    if found != {"GAS": 1, "STATICCALL": 1} or b"\x5a\xfa" not in wallet:
        sys.exit("KeystoreWallet does more than one STATICCALL with GAS directly in front of it")
    print("  the one STATICCALL has GAS directly in front of it: its Keystore call")


if __name__ == "__main__":
    main()
