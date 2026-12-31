# The account as a sender of frame transactions (EIP-8141)

**Status: runs on the executable specification of the Bogota devnet.** Fifteen frame transactions, each
sent from two builds of the account and signed by the Rust signer, are processed by
`ethereum/execution-specs` at commit `4e1f4b2` (branch `devnets/bogota/3`, 7 December 2026) with the
expected receipts and post-state. Not run on a client or a network. The EIP is a draft and has changed
between devnet releases; the text of the EIP has moved again since this commit, see
[What the current text changes](#what-the-current-text-changes).

The two builds:

| | `RollingAccountFramesOnly` | `RollingAccountFrames` |
|---|---|---|
| Source | `frames/RollingAccountFramesOnly.yul` | `src/accounts/RollingAccountFrames.sol` |
| What it does | sends frame transactions and nothing else | `RollingAccount` with its direct `execute`, batches and recovery, and the frame path added |
| Frame opcodes | in its own code | behind a helper contract, `FrameEnv`, because Solidity cannot emit them |
| Calls its `VERIFY` frame makes | none | two, both to `FrameEnv` |
| Code | 868 bytes | 8,617 bytes |
| Parameter sets | `l1`, whose sizes are written into the code | any |

The figures on this page are those of `RollingAccountFramesOnly` unless a line names the other.

| Transaction | Whole transaction | Proof frame | VERIFY frame | Roll frame |
|---|---|---|---|---|
| proof, validation, roll, one call to a contract | 70,722 gas | 29,500 | 3,013 | 10,525 |
| proof, validation, roll, an ETH transfer | 76,722 | 29,500 | 3,013 | 10,525 |
| the same call, paid for by a sponsor | 74,274 | 29,500 | 3,081 | 10,525 |
| recovery: proof by the stateless key, validation, roll | 236,785 | 53,000 | 682 | 13,940 |

The same four from `RollingAccountFrames`. Its `VERIFY` frame pays for two calls to `FrameEnv`; the
recovery transaction is charged the calldata floor from either build, so its total does not move.

| Transaction | Whole transaction | Proof frame | VERIFY frame | Roll frame |
|---|---|---|---|---|
| through `FrameEnv`: one call to a contract | 75,998 gas | 29,500 | 7,881 | 10,933 |
| through `FrameEnv`: an ETH transfer | 81,998 | 29,500 | 7,881 | 10,933 |
| through `FrameEnv`: the same call, paid for by a sponsor | 79,556 | 29,500 | 7,955 | 10,933 |
| through `FrameEnv`: recovery | 236,785 | 53,000 | 5,375 | 14,340 |

Two more transactions run in the same test for comparison, each making the same call to a contract:

| Sender | Signature in the transaction | Whole transaction |
|---|---|---|
| an account without code, secp256k1 | 65 bytes | 21,809 gas |
| **this account** | **572 bytes**, 604 with the seed and root in front | **70,722** |
| an account that accepts one leanSPHINCS key, checked by the protocol's own verifier | 7,740 bytes | 513,009 |

![Gas for one call sent as an EIP-8141 frame transaction](../docs/img/frames.png)

leanSPHINCS is the post-quantum scheme the EIP builds in. Its verification is cheap, 13,200 gas at this
commit, and the transaction pays for the bytes: the calldata floor of 64 gas per byte binds. This account
costs a seventh of that, and a little over three times what an ECDSA account costs.

A direct `execute` of `RollingAccount` costs 69,879 gas under the rules of the Amsterdam upgrade and needs
somebody else to send it, and a user operation through the ERC-4337 EntryPoint costs 135,899. A frame
transaction is sent and paid for by the account itself.

## How a signature reaches the account

A frame transaction carries its signatures in `PROOF` frames at the front of the frame list. A proof frame
proves a claim `(verifier, key, msg)`: the verifier, the frame's target, accepted a proof for the key and
the message. A zero message stands for the transaction's signature hash. The proof is left out of the
signature hash, which commits only to its length.

The verifier is either one the protocol builds in, or a contract. A contract verifier runs in the *pure
context*: it sees its calldata, `key | msg | proof`, and nothing else. No storage, no caller, no calls
except to precompiles. So everything that decides which signatures count has to be in the 32-byte key.

`TSXMSSProofVerifier` is such a contract:

    proof = seed | root | TS-XMSS signature
    key   = keccak256(seed, root, height, tree)

The height is the length of the authentication path and the tree is the one the signing leaf belongs to.
A key therefore names one tree of one account. The account computes the same key from its storage and asks,
with the `HASCLAIM` instruction, whether the transaction proves it.

The proof frame is charged its whole execution budget, whatever the verifier uses. The test signature needs
28,922 gas (3,000 of it the verifier's cold access) and signatures differ by a few hundred gas with the
digits of the message, so the budget is 29,500. A wallet can run the verifier on its signature before
sending and sign again if the budget does not cover it.

## The problem

Every other path of the account rolls its key in the same step that checks the signature. A frame
transaction separates the two. Proof frames are pure, and validation happens in a `VERIFY` frame, which the
protocol runs as a static call: it may read the sender's storage and approve, and nothing else. An account
with a one-time key cannot mark the key as used there.

## The design

    frame 0      PROOF   to the proof verifier, data key | 0 | seed | root | signature
    frame k      VERIFY  to the account, data validateFrame()
    frame k+1    SENDER  to the account, data roll(nextRoot)
    frame k+2…   SENDER  the calls themselves

The `VERIFY` frame tests for the claim of the key in force over the signature hash, and refuses to approve
unless the next frame is a roll that is certain to take effect:

* a `SENDER` frame whose target is the account, calling `roll` with one argument;
* carrying no value: `roll` takes none, so the frame would revert;
* with at least 50,000 execution gas, several times the 10,525 the roll uses;
* not part of an atomic batch, where a later frame failing would undo it;
* in a transaction without `ASSERT` frames (EIP-7906), one of which failing undoes every frame after the
  approval.

`VERIFY` frames between the two are skipped, so a sponsor's payment approval can sit there.

The next key is in the data of the roll frame, and the signature hash covers every frame. So the next key
is signed, the calls are signed, and the chain, the account and the protocol nonce are signed, without the
account hashing any of it.

The result is the property the other paths have: **an accepted signature always moves the account to the
next key, whatever the calls after it do.** The roll runs before the calls and outside any batch.

Recovery has the same shape with `TSFORSProofVerifier`, `validateRecoveryFrame()` and
`rollByRecovery(newRoot)`, and one more rule: the roll must be the last frame. The recovery key can install
a key. It cannot make the account call anything.

## Two mistakes in the earlier version of this list

The list above is short, and the first version of it, written against the devnet release of October 2026,
was wrong twice. Both are fixed; they are recorded here because they are the argument of the last section.

* **Value on the roll frame.** The check did not look at the frame's value. A roll frame that carries one
  wei reverts, because `roll` is not payable. The transaction stays valid, the nonce is used and the key
  does not move. Confirmed on the executable specification before the fix; `roll_with_value` in the test is
  the same transaction, now refused.
* **A mode number that changed its meaning.** The frame that can undo the execution was `POST_TX`, mode 3.
  In the current specification mode 3 is `PROOF`, and the frame that undoes the execution is `ASSERT`,
  mode 4. A port that kept the constant would have checked the wrong thing without any test failing,
  because the stand-in used in the local tests is written from the same assumptions as the account.

## The pieces

| File | What |
|---|---|
| `frames/RollingAccountFramesOnly.yul`, `.bin` | the frames-only account: the two validation functions, the two roll functions, three views, and the frame opcodes in its own code |
| `src/accounts/RollingAccountFrames.sol` | `RollingAccount` with the same two validation functions and two roll functions added |
| `src/verifiers/TSXMSSProofVerifier.sol`, `TSFORSProofVerifier.sol` | contract verifiers for proof frames: everyday signatures and the recovery key |
| `src/libraries/FrameClaims.sol` | the claim keys and the signed digests, shared by the account and the verifiers |
| `frames/FrameEnv.yul`, `frames/FrameEnv.bin` | the frame opcodes behind an ordinary call, 180 bytes. Solidity cannot emit them, so `RollingAccountFrames` reads the transaction with a static call to this contract and approves with a delegate call to it |
| `test/utils/MockFrameEnv.sol` | a stand-in for `FrameEnv` in a local EVM, which has no frame opcodes |
| `test/unit/RollingAccountFrames.t.sol` | 23 tests: the decisions of `RollingAccountFrames` against the stand-in, and the two verifiers called directly |
| `test/unit/RollingAccountFramesOnly.t.sol` | 12 tests of the frames-only account outside a frame transaction: its constructor, the roll functions, and that it derives the claim keys `RollingAccountFrames` derives, in every epoch |
| `script/FramesFixture.s.sol`, `frames/fixture.json` | the runtime code of the five contracts, built with the test keys |
| `frames/test_rolling_account_frames.py` | 15 frame transactions, each sent from both builds, and 2 for comparison, for the test framework of `ethereum/execution-specs` |
| `frames/native/tsxmss-protocol-verifier.patch` | an experiment: the scheme as two protocol verifiers, for the executable specification at commit 4e1f4b2 |
| `script/NativeFixture.s.sol`, `frames/native/fixture.json`, `frames/native/test_rolling_account_native.py` | the account on those verifiers: 7 transactions for `l1`, 8 for `s160`, and 2 for comparison |
| `src/keystore/Keystore.sol` | the Keystore of EIP-8571, a draft: its reference implementation, copied unchanged |
| `frames/keystore/RollingKeyAuthenticator.yul`, `.bin` | the key as a key type of that Keystore: answers for a key only in a transaction that also replaces its row |
| `frames/keystore/RollingSlotAuthenticator.yul`, `.bin` | the same key type with the key in force kept in one word of the authenticator's own storage: the account's row never changes |
| `frames/keystore/KeystoreWallet.yul`, `.bin` | a wallet with its keys in the Keystore and no code about one-time keys, 143 bytes |
| `script/KeystoreFixture.s.sol`, `frames/keystore/fixture.json`, `frames/keystore/test_rolling_key_keystore.py` | 25 transactions of that wallet for the executable specification |
| `frames/keystore/test_rolling_slot_keystore.py` | 20 transactions of the same wallet with the key in the authenticator's storage |
| `test/unit/KeystoreKey.t.sol`, `test/unit/KeystoreSlotKey.t.sol` | 6 and 6 tests of what a local EVM can run of the two: the calls of a key change and the storage slots the specification tests write |
| `tools/build_yul.py` | rebuilds the `.bin` files from the Yul sources |
| `tools/frame_opcodes.py` | checks that the frames-only account, and the contracts of `frames/keystore/`, contain none of the opcodes the public mempool forbids in a sender's `VERIFY` frame, and counts the storage reads of the authenticator that has them |

The `.bin` files are the output of

    solc --strict-assembly --optimize --bin frames/<name>.yul

with solc 0.8.28. `python tools/build_yul.py` writes them, and CI fails if a committed file differs from
what its source produces.

## Running it on the executable specification

    cd signer && cargo build --release && cd ..
    forge script script/FramesFixture.s.sol            # writes frames/fixture.json

    git clone --branch devnets/bogota/3 https://github.com/ethereum/execution-specs
    cd execution-specs && git checkout 4e1f4b2
    cp ../frames/test_rolling_account_frames.py tests/bogota/eip8141_frame_transactions/
    uv sync
    ROLLING_XMSS=<path of this repository> uv run fill --fork Bogota \
        tests/bogota/eip8141_frame_transactions/test_rolling_account_frames.py

The test places the two verifiers and one build of the account in the pre-state, and `FrameEnv` only for
the build that calls it. It builds each transaction, asks the signer for a signature of the digest of its
signature hash, and lets the specification process it. CI does the same.

| Case | Expected |
|---|---|
| a call; an ETH transfer | every frame succeeds, the key has rolled, the transfer arrived |
| a call paid for by a sponsor, whose payment approval sits between validation and the roll | every frame succeeds, the key has rolled, the sponsor paid and the account's balance is untouched |
| the call after the roll reverts | the transaction stays valid, that frame fails, the key has rolled |
| bad signature; a proof by a key of another tree; the key in force "proved" by a verifier that accepts everything | invalid transaction |
| no roll frame; roll inside an atomic batch; roll with 49,999 gas; roll with value; roll aimed at another contract; an `ASSERT` frame at the end | invalid transaction |
| recovery | the key has rolled, `Recovered` is logged |
| recovery with a transfer after the roll | invalid transaction |

## What is tested and what is not

On the executable specification: everything in the table above, from both builds, which exercises every
frame opcode they use, the proof frames with both verifiers in the pure context, the approval, and each of
the account's rules about the roll frame.

In a local EVM: `RollingAccountFrames` with a stand-in for `FrameEnv`
(`test/unit/RollingAccountFrames.t.sol`), the same decisions and a few more, and the verifiers against
wrong keys, wrong messages and malformed proofs. Of the frames-only account a local EVM can run only what
does not touch a frame opcode (`test/unit/RollingAccountFramesOnly.t.sol`); what its `VERIFY` frame decides
is tested on the specification alone.

Not tested:

* **No client and no network.** The specification is the reference the clients are tested against, but it
  is not one of them.
* **The symbolic checks** of `docs/FORMAL.md` do not cover either build.
* **The frames-only account with a verifier that takes the public key** (see the next section): there is no
  such verifier to send a transaction to, so only the key it would present is tested.

## What the public mempool admits

The EIP's public mempool rules are narrower than its consensus rules. Two of them decide for this account
(text of the EIP on 25 December 2026):

* **The sender's `VERIFY` frame** may make no call except a `STATICCALL` to a precompile, and may not read
  the storage, balance or code of another account, block data, or `GAS`. `RollingAccountFrames` does not
  pass: it calls `FrameEnv`. `RollingAccountFramesOnly` does: its code contains none of those opcodes, which
  `tools/frame_opcodes.py` checks in CI on the code as built. This is a check against the text of the rule;
  the specification has no mempool to send the transaction through.
* **Proof frames** must target a verifier the protocol builds in. A contract verifier, however small, is
  valid in a block and is not propagated. No account code can change that: the rule is about the verifier.

The everyday transaction of the test also has the shape the mempool asks for: proof, then one `VERIFY`
frame that approves execution and payment, with 59,500 gas of limits in that prefix against the 100,000
allowed. The sponsored one does not, a second `VERIFY` frame is not admitted.

So today a transaction of this account reaches a block through a builder or a private pool, not through
public gossip, and the second rule is the only thing in the way. The only post-quantum signature the public
mempool carries is leanSPHINCS, at the price in the table at the top.

If the protocol had a TS-XMSS verifier of its own, `RollingAccountFramesOnly` could use it as it is: a
constructor argument makes it present the public key itself, seed and root, as the claim key, where
`TSXMSSProofVerifier` takes a hash that names the tree. The next section measures that.

## If the scheme were built in

EIP-8141 defines no verifier for this scheme, and nobody has proposed one. `frames/native/` measures what
the account would be charged if there were one. A patch adds the scheme to the executable specification as
a protocol verifier, next to secp256k1 and leanSPHINCS, and a test sends the same call through it. This is
an experiment on a patched copy of the specification; nothing in it is part of the EIP.

| One call, key rolled | Whole transaction | Proof frame | Validation | Roll |
|---|---|---|---|---|
| `l1`, verifier built in | 57,292 | 4,600 | 2,892 | 10,525 |
| `l1`, contract verifier, from the table at the top | 70,722 | 29,500 | 3,013 | 10,525 |
| `s160`, verifier built in | 77,772 | 6,000 | 7,881 | 10,933 |
| `s160`, contract verifier, measured once | 87,474 | 36,000 | | |

Both built-in figures are the calldata floor of that devnet: 13,900 gas plus 64 for each byte of the
transaction, 678 bytes with `l1` and 998 with `s160`. Execution alone comes to 45,189 and 57,154 gas
(measured once, with the floor switched off in the specification). So with a built-in verifier the account
pays for the length of its signature and for nothing else: the signature check, the validation and the key
roll all fit under the floor. If only the proof bytes were priced at the 48 gas of the current text and
nothing else changed, the two floors would be about 48,100 and 63,500, still above execution. That is
arithmetic, not a run.

**The verifiers.** `TSXMSS_VERIFIER` at `0x81a6` costs 4,500 gas and `TSXMSS160_VERIFIER` at `0x81a7`
costs 5,900. A verification takes 174 Keccak-f permutations with 16-byte hash values and 229 with 20-byte
ones, the same number for every valid signature; at 25.5 gas each, the rate at which the EIP prices
leanSPHINCS, that rounds up to these two costs. They are not benchmarks of a client. The verifiers keep no
state: that a one-time key signs once is the account's duty, which is why it rolls its key in every
transaction. The signature is over the transaction's signature hash as it is.

**The keys.** With `l1` the public key, 16 bytes of seed and 16 of root, is the 32-byte key of the claim,
and the proof is the signature. The account is `RollingAccountFramesOnly` with the constructor argument
above. With `s160` the public key has 40 bytes and a claim of this devnet holds 32. So that verifier takes
the key `RollingAccountFrames` already tests for with its contract verifier, the hash of the seed, the
root, the height and the tree number, and the proof carries the 20-byte seed in front of the signature.
The account is `RollingAccountFrames` unchanged, which is why its validation costs what it costs through
`FrameEnv`. The current text of the EIP admits keys of up to 64 bytes; there the public key itself could
be the key. Not run.

To repeat it, after the steps under "Running it on the executable specification":

    forge script script/NativeFixture.s.sol            # writes frames/native/fixture.json
    cd execution-specs
    git apply ../frames/native/tsxmss-protocol-verifier.patch
    cp ../frames/native/test_rolling_account_native.py tests/bogota/eip8141_frame_transactions/
    ROLLING_XMSS=<path of this repository> uv run fill --fork Bogota --output=fixtures-native \
        tests/bogota/eip8141_frame_transactions/test_rolling_account_native.py

The fixture and the test follow the parameter set in force, `l1` or `s160`. The test sends a call, an ETH
transfer and a call signed by another leaf of the tree, and checks that a damaged signature, a signature
of another message, a proof frame one gas short and, with `s160`, another seed are all invalid
transactions. CI runs it for `l1`. The `s160` figures are written in the test and were filled once.

## As a key type of the Keystore (EIP-8571)

EIP-8571 is a draft of one shared contract, the Keystore, that holds the keys of every account as rows
`id | config | authenticator`. An authenticator is a contract that verifies signatures of one key type and
answers with the id of the key that signed. Two open pull requests to EIP-8141 build on it: 13031 lets a
wallet call the Keystore from its `VERIFY` frame without losing the public mempool, and 13025 moves the keys
of the default account into it. The aim of the draft is that a new key type is one new authenticator, with
no change to the Keystore and none to the account's code.

`frames/keystore/` holds that aim against a key that may sign once. The account is `KeystoreWallet`, 143
bytes, the wallet of the example pull request 13031 adds to the EIP: it asks the Keystore which of its keys
signed the transaction, and approves. It has no code about one-time keys. The Keystore is the reference
implementation of the EIP, copied unchanged into `src/keystore/Keystore.sol`.

    frame 0      PROOF   to the proof verifier, as above
    frame 1      VERIFY  to the account, data authenticator | id
    frame 2      SENDER  to the Keystore, addSigner(id of the next tree, 0, authenticator)
    frame 3      SENDER  to the Keystore, removeSigner(id)
    frame 4…     SENDER  the calls themselves

The key in force is a row of the account, and its id is the claim key of the tree. `RollingKeyAuthenticator`
answers with that id only if the transaction proves the claim and the two frames after validation replace
the row. The rules are those the account's own roll frame has, applied to both frames: a `SENDER` frame to
the Keystore, without value, with enough execution gas and, for the new row, enough state gas, outside any
atomic batch, in a transaction without `ASSERT` frames. The row that is added has to be a full key, or the
Keystore would refuse to let the old one go. And the authenticator answers only in the sender's own `VERIFY`
frame, so the rows those two frames change are the rows of the account it is asked about. The property is
the one the account has: **an accepted signature always removes the key that made it**, and here the
account's code never hears of it.

| One call, key replaced | Whole transaction | Proof frame | Validation | Key change |
|---|---|---|---|---|
| this account's own code, from the table at the top | 70,722 gas | 29,500 | 3,013 | 10,525 |
| a row of the Keystore | 189,537 | 29,500 | 11,297 | 28,310 and 14,319, with 97,920 of state gas |

So it works with a wallet that was not written for it, and it costs 2.7 times what the account's own code
costs. Where the 118,815 gas go, by subtraction from the receipts:

* **108,408 for the key change.** The two Keystore frames use 42,629 gas of execution and 97,920 of state
  gas, and 21,616 come back as refunds: 11,616 for the row that is cleared and 10,000 for the counts, which
  end at the value they had. The account's own roll costs 10,525.
* **8,284 for validation.** The wallet calls the Keystore, the Keystore calls the authenticator and reads
  the row.
* **2,123 of intrinsic gas** for one more frame and longer frame data.

The first line is the layout of the Keystore, not this key. A row is filed under its id and the id names the
key, so a new key is a new storage slot: 97,920 gas, what a new storage slot is charged at this commit of
the specification. It is charged in full although the transaction clears a slot of the same size and the
account has one row before and after; state gas comes back only for a slot that is set and cleared within
one transaction. For a key that is replaced now and then this is a one-off. A key that is replaced in every
transaction pays it every time, and so would any hash-based key whose tree is not large enough to last.

Even so the transaction costs less than half of the 513,009 gas of the leanSPHINCS account in the table at
the top. That account keeps its key; through the Keystore it would pay the dearer validation and no key
change. Not measured here.

### The key in the authenticator's own storage

The slot does not have to be the Keystore's. `RollingSlotAuthenticator` is the same key type with one
difference: the account has one row that never changes, `id | 0 | authenticator`, where the id is a name
the account chose for its chain of one-time keys, and the key in force is one word in the authenticator's
storage, at `keccak256(account || id)`. A transaction replaces that word in place.

    frame 0      PROOF   to the proof verifier, as above
    frame 1      VERIFY  to the account, data authenticator | id
    frame 2      SENDER  to the authenticator, roll(id, next key)
    frame 3…     SENDER  the calls themselves

The wallet is the same `KeystoreWallet` and the Keystore is the same unchanged reference implementation; no
transaction writes to it. The authenticator answers with the id only if the sender has a key under it, the
transaction proves the claim for that key, and the frame after validation is a `roll` of that id to a key
that is neither zero nor the one that signed, under the rules of the account's own roll frame. `roll` writes
the caller's own word and nothing else, so an account can only change its own keys, and it logs the new key.

| One call, key replaced | Whole transaction | Proof frame | Validation | Key change |
|---|---|---|---|---|
| the account's own code, as above | 70,722 gas | 29,500 | 3,013 | 10,525 |
| one word of the authenticator, the row unchanged | 83,800 | 29,500 | 13,181 | 12,155 |
| a row of the Keystore, replaced | 189,537 | 29,500 | 11,297 | 28,310 and 14,319, with 97,920 of state gas |

That is 105,737 gas less than replacing the row, and 13,078 more than the account's own code: 10,168 for a
validation that goes through the wallet, the Keystore and the authenticator and reads a slot in each of the
last two, 1,630 for the key change, which here also writes a log, and 1,280 of intrinsic gas for longer
frame data. No state gas is charged, because no slot is created.

What it gives up is in the rules, not in the Keystore. The authenticator reads its own storage inside a
Keystore call, and pull request 13031 lets only the Keystore read storage there. The word it reads is at
`keccak256(sender || id)`, the form ERC-7562 calls storage associated with the sender, so a rule that
admits it would be the one that standard already has; it is not in the text. And the Keystore no longer
shows which key is in force: it shows that the account is held by this authenticator under this id, and the
key is read from the authenticator, `keyOf(account, id)`, or from its `KeyRolled` log.

To repeat it, after the steps under "Running it on the executable specification":

    forge script script/KeystoreFixture.s.sol          # writes frames/keystore/fixture.json
    cd execution-specs
    cp ../frames/keystore/test_rolling_*_keystore.py tests/bogota/eip8141_frame_transactions/
    ROLLING_XMSS=<path of this repository> uv run fill --fork Bogota --output=fixtures-keystore \
        tests/bogota/eip8141_frame_transactions/test_rolling_key_keystore.py \
        tests/bogota/eip8141_frame_transactions/test_rolling_slot_keystore.py

The test sends a call, an ETH transfer and a call that reverts after the key change, and 22 transactions
that must be invalid: a damaged signature, a key without a row, a claim under another verifier, another
authenticator named, and eighteen in which the signature is good and the key change is missing, aimed
elsewhere, in the wrong order, or not certain to take effect. With the authenticator's rules about the two
frames switched off, seventeen of those become valid transactions; that was run once, by hand.

The second test does the same with the key in the authenticator's storage: the same three transactions, and
17 that must be invalid, of which eleven have a good signature and a roll that is missing, aimed elsewhere,
of another id, to the same key or to zero, or not certain to take effect. With the authenticator's rules
about the roll frame switched off, those eleven become valid transactions; run once, by hand, as well.

What this does not show:

* **Drafts on drafts.** EIP-8571 is read at commit `4289f36` of ethereum/EIPs (23 December 2026), and both
  pull requests are open. The executable specification used here is older than all three: the Keystore is
  an ordinary contract at a test address, and `KeystoreWallet` stands in for a default account that does
  not exist in it.
* **The public mempool.** By the text of pull request 13031 the wallet makes its one Keystore call and the
  authenticator reads no storage, makes no call and never executes `GAS`; `tools/frame_opcodes.py` checks
  those opcodes on the code as built. `RollingSlotAuthenticator` reads storage, so that text does not admit
  it. The proof frame still targets a contract verifier, which the mempool does not carry, as in the section
  above.
* **No signature of a bare hash.** `authenticate(hash, data)` answers zero, so this key type gives no
  ERC-1271 signature and no ERC-4337 operation through the Keystore: a view call cannot remove a row.
* **A row under the next id.** If the account already has one, `addSigner` reverts and the key that signed
  stays. Code in a Keystore call may not call the Keystore, so the authenticator cannot look; the signer has
  to keep its ids apart, and one that derives each tree from its seed and the tree number does.
* **A row that is removed and added again.** With the key in the authenticator's storage, `removeSigner`
  does not touch that word: the Keystore does not tell an authenticator that a row is gone. A row added
  again under the same id is answered for by the key that was left there. A wallet that retires a chain of
  keys ends it with `roll(id, 0)`, or never uses the id again.
* **Who else may write the word.** `RollingSlotAuthenticator` writes only the caller's own word. A node
  cannot tell that from where the word is: another authenticator could keep words at the same kind of slot
  and let anyone overwrite them, and with them the pending transactions of many senders. A mempool rule
  that admits reads of an authenticator's storage has to know that the writes are restricted, from the
  code of the authenticator or from a stake behind it. Neither is in the drafts.
* **Recovery.** The stateless recovery key would be a second row with an authenticator of its own. Not
  built.

## What the current text changes

The text of the EIP on 31 December 2026 differs from the executable specification used here. Read, not run:

* a claim is `k | m | key | msg` with lengths from 32 to 64 bytes, and the signature hash can be 40 bytes;
  the verifiers here take the fixed 32-byte form;
* `TXPARAM` no longer returns the signature hash; `HASCLAIM` reads the claim from memory, and a zero
  message in it stands for the signature hash;
* the signature hash is the root of an SSZ tree hashed with SHAKE256, where the specification used here
  hashes the RLP encoding with Keccak-256. The account does not compute it, so its checks stay the same;
* the intrinsic cost is 9,000 instead of 12,000;
* the floor counts 70 bytes for every frame on top of the frame's data, whatever the frame encodes to;
* leanSPHINCS signatures are 6,772 bytes, verified for 23,500 gas, with a floor of 48 gas per proof byte.

By the formulas of that text, each of the three transactions compared at the top is charged its floor:

| Sender | Frames | Bytes of frame data | Floor, which is charged | Standard cost |
|---|---|---|---|---|
| secp256k1, an account without code | 3 | 131, 65 of them at 48 gas | about 29,800 | about 18,000 |
| this account | 4 | 710 | about 72,400 | about 67,700 |
| leanSPHINCS, the protocol's own verifier | 3 | 6,854, 6,772 of them at 48 gas | about 352,700 | about 146,000 |

The floor is 9,000 gas, 64 for each of the 70 bytes of every frame, and 64 for each byte of data, or 48 if
the byte is in a proof for a verifier the protocol builds in. For this account that is
`9,000 + 64 * (4 * 70 + 710)`. Its verifier is a contract, so its 604 proof bytes are counted at 64. The
standard cost takes the frame gas measured here and, for the two built-in verifiers, the cost the text
gives them. On these figures the account costs about 2.4 times an ECDSA account and a fifth of a
leanSPHINCS one, where the run on the devnet gives 3.2 times and a seventh. Estimates, not measurements:
the executable specification has no devnet release with this text yet.

## Open questions this raises for the EIP

* Stateful signature schemes need a write that is tied to validation. Here it is a frame the validation
  insists on. That works, but each account has to get the "certain to take effect" conditions right, they
  depend on other EIPs in the bundle (atomic batches, `ASSERT` frames), and this repository got them wrong
  twice. A flag that makes a transaction invalid when a later frame fails would break the split between
  validation and execution, which is the wrong price. A read-only fact would be enough: one bit, computed by
  the protocol, that says no other frame can undo this one.
* The validation prefix already keeps its effects when an `ASSERT` frame fails. A roll frame placed before
  the payment approval would be inside it. The mempool rules do not allow that shape.
* A tree whose leaves are indexed by the protocol's nonce needs no write and no roll frame: the nonce the
  protocol increments is what spends the leaf. It costs a longer authentication path in every signature
  and a few leaves per nonce, because replacing a pending transaction signs the same nonce again. Not built
  here yet.
* In the Keystore of EIP-8571 a key change is a new row, and a new row is a new storage slot. An account
  that replaces its key in every transaction pays for one each time, 97,920 gas on this specification,
  where its own code overwrites a slot. Three things would remove most of that difference. A row that could
  be changed in place, and state gas that comes back when a transaction clears as much as it sets, are
  changes to the drafts, and neither is built here. The third needs no change to the Keystore: the
  authenticator keeps the key in its own storage and the row stays as it is. It is built and measured above,
  and costs 83,800 gas; what it needs is a mempool rule that lets an authenticator read a slot associated
  with the sender.
* A 572-byte signature that verifies for 26,000 gas in the EVM cannot use the public mempool, and a
  7,740-byte one can. Whether pure-context contract verifiers under a gas cap could be admitted is the
  question this account has the most interest in.
