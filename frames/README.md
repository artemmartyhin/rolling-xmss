# The account as a sender of frame transactions (EIP-8141)

**Status: designed, written, and tested against a stand-in for the new opcodes. Not yet executed on an
implementation of the EIP.** The EIP is a draft and has changed between devnet releases; this follows the
Bogota frames devnet of `ethereum/execution-specs` (branch `devnets/frames/1`, tag
`tests-frames-devnet@v1.0.0`).

## The problem

Every other path of the account rolls its key in the same step that checks the signature. A frame
transaction separates the two. Validation happens in a `VERIFY` frame, which the protocol runs as a static
call: it may read the sender's storage and approve, and nothing else. An account with a one-time key
cannot mark the key as used there.

The EIP's public mempool rules say the same from the other side: no state writes during validation.

## The design

    frame k      VERIFY  to the account, data validateFrame()
    frame k+1    SENDER  to the account, data roll(nextRoot)
    frame k+2…   SENDER  the calls themselves

The `VERIFY` frame checks the signature of the transaction's signature hash under the key in force, and
refuses to approve unless the next frame is a roll that is certain to take effect:

* a `SENDER` frame whose target is the account, calling `roll` with one argument;
* with at least 30,000 execution gas, several times what one storage write costs;
* not part of an atomic batch, where a later frame failing would undo it;
* in a transaction without `POST_TX` frames, whose failure undoes every frame.

`VERIFY` frames between the two are skipped, so a sponsor's payment approval can sit there.

The next key is in the data of the roll frame, and the signature hash covers every frame. So the next key
is signed, the calls are signed, and the chain, the account and the protocol nonce are signed, without the
account hashing any of it again.

The result is the property the other paths have: **an accepted signature always moves the account to the
next key, whatever the calls after it do.** The roll runs before the calls and outside any batch.

What this buys beyond compatibility: the calls are made by the protocol with the account as the caller.
There is no `execute` wrapper, a batch is just more frames, and the EIP's atomic batches and sponsors work
unchanged.

Recovery has the same shape, `validateRecoveryFrame()` then `rollByRecovery(newRoot)`, with one more rule:
the roll must be the last frame. The recovery key can install a key. It cannot make the account call
anything.

The signature is entry 0 of the transaction's `signatures` list with the `ARBITRARY` scheme. The protocol
leaves its bytes out of the signature hash and does not interpret them.

## The pieces

| File | What |
|---|---|
| `src/accounts/RollingAccountFrames.sol` | the account: the two validation functions, the two roll functions |
| `frames/FrameEnv.yul`, `frames/FrameEnv.bin` | the frame opcodes behind an ordinary call, 173 bytes. Solidity cannot emit them, so the account reads the transaction with a static call to this contract and approves with a delegate call to it |
| `test/utils/MockFrameEnv.sol` | a stand-in for `FrameEnv` in a local EVM, which has no frame opcodes |
| `test/unit/RollingAccountFrames.t.sol` | 15 tests of the account's decisions against the stand-in |

`FrameEnv.bin` is the output of

    solc --strict-assembly --optimize --bin frames/FrameEnv.yul

with solc 0.8.28.

## What is tested and what is not

Tested, in a local EVM with the stand-in: a valid signature approves and the roll installs the next key;
the same signature is dead afterwards; a bad signature, a signature over another transaction and a key of
another tree are refused; each of the eight ways the next frame can fail to be a sure roll is refused; the
recovery key validates a recovery and nothing else, and only when the roll is the last frame; only the
account itself can roll; outside a frame transaction nothing validates.

Not tested:

* **`FrameEnv` has never run.** The opcode bytes and the order of their operands were checked by hand
  against `src/ethereum/forks/bogota/vm/instructions/frame.py` and against the assembly solc produces. That
  is reading, not execution.
* **No frame transaction has been processed.** Whether the protocol accepts the transaction, what it costs,
  and whether the account's validation fits under the EIP's mempool cap of 100,000 gas are not measured.
  The verifier alone costs 25,000; reading the transaction and the two extra calls should add a few
  thousand. That is an estimate.
* **The mempool rules** (which opcodes and storage a validation may touch) are followed by construction:
  validation reads the account's own storage and calls the account and one stateless contract. No node has
  checked it.

The executable specification can settle all three: it is a Python implementation of the devnet's EVM with a
test framework that builds frame transactions. Running it is the next step.

## Open questions this raises for the EIP

* Stateful signature schemes need a write that is tied to validation. Here it is a frame the validation
  insists on. That works, but each account has to get the "certain to take effect" conditions right, and
  they depend on details of other EIPs in the bundle (atomic batches, `POST_TX`). A flag on a frame that
  says "this frame must succeed or the transaction is invalid" would make the pattern safe by construction.
* The protocol nonce and the account's transaction number advance together but are stored twice. With
  keyed nonces (EIP-8250) an account could take its position from the protocol's nonce and store only the
  root.
