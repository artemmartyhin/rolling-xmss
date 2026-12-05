# The account as a sender of frame transactions (EIP-8141)

**Status: runs on the executable specification of the frames devnet.** Eleven frame transactions sent by
this account, signed by the Rust signer, are processed by `ethereum/execution-specs` at tag
`tests-frames-devnet@v1.0.0` (branch `devnets/frames/1`) with the expected receipts and post-state. Not run
on a client or a network. The EIP is a draft and has changed between devnet releases.

| Transaction | Whole transaction | VERIFY frame | Roll frame |
|---|---|---|---|
| validation, roll, one call to a contract | 69,445 gas | 32,433 | 10,911 |
| validation, roll, an ETH transfer | 75,469 | 32,433 | 10,911 |
| recovery: validation by the stateless key, roll | 230,330 | 56,128 | 14,384 |

The EIP's public mempool cap on validation is 100,000 gas; the everyday validation uses a third of it and
the recovery a little over half. For comparison, under the rules of the Amsterdam upgrade a direct
`execute` of the same account costs 69,797 gas and needs somebody else to send it, and a user operation
through the ERC-4337 EntryPoint costs 135,899. A frame transaction is sent and paid for by the account
itself and costs about what the bare call does.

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
* with at least 50,000 execution gas, several times the 10,911 the roll uses;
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
| `script/FramesFixture.s.sol`, `frames/fixture.json` | the runtime code of both contracts, built with the test keys |
| `frames/test_rolling_account_frames.py` | 11 frame transactions for the test framework of `ethereum/execution-specs` |

`FrameEnv.bin` is the output of

    solc --strict-assembly --optimize --bin frames/FrameEnv.yul

with solc 0.8.28.

## Running it on the executable specification

    cd signer && cargo build --release && cd ..
    forge script script/FramesFixture.s.sol            # writes frames/fixture.json

    git clone --depth 1 --branch tests-frames-devnet@v1.0.0 https://github.com/ethereum/execution-specs
    cp frames/test_rolling_account_frames.py execution-specs/tests/bogota/eip8141_frame_transactions/
    cd execution-specs && uv sync
    ROLLING_XMSS=<path of this repository> uv run fill --fork Bogota \
        tests/bogota/eip8141_frame_transactions/test_rolling_account_frames.py

The test places `FrameEnv` and the account in the pre-state, builds each transaction, asks the signer for
a signature of the digest of its signature hash, and lets the specification process it. CI does the same.

| Case | Expected |
|---|---|
| a call; an ETH transfer | every frame succeeds, the key has rolled, the transfer arrived |
| the call after the roll reverts | the transaction stays valid, that frame fails, the key has rolled |
| bad signature; a key of another tree | invalid transaction |
| no roll frame; roll inside an atomic batch; roll with 49,999 gas; roll aimed at another contract | invalid transaction |
| recovery | the key has rolled, `Recovered` is logged |
| recovery with a transfer after the roll | invalid transaction |

## What is tested and what is not

On the executable specification: everything in the table above, which exercises every frame opcode
`FrameEnv` uses, the approval, and the account's rules about the roll frame.

In a local EVM with a stand-in for `FrameEnv` (`test/unit/RollingAccountFrames.t.sol`): the same decisions
and a few more, such as a sponsored transaction where the account approves execution only, a transaction
with a `POST_TX` frame, and a signature that is dead after the roll.

Not tested:

* **No client and no network.** The specification is the reference the clients are tested against, but it
  is not one of them.
* **The mempool rules** (which opcodes and storage a validation may touch) are followed by construction:
  validation reads the account's own storage and calls the account and one stateless contract. The
  specification checks consensus, not mempool policy, and no node has checked it.
* **A sponsored transaction and a `POST_TX` frame** are covered only against the stand-in.
* **The symbolic checks** of `docs/FORMAL.md` do not cover this contract.

## Open questions this raises for the EIP

* Stateful signature schemes need a write that is tied to validation. Here it is a frame the validation
  insists on. That works, but each account has to get the "certain to take effect" conditions right, and
  they depend on details of other EIPs in the bundle (atomic batches, `POST_TX`). A flag on a frame that
  says "this frame must succeed or the transaction is invalid" would make the pattern safe by construction.
* The protocol nonce and the account's transaction number advance together but are stored twice. With
  keyed nonces (EIP-8250) an account could take its position from the protocol's nonce and store only the
  root.
