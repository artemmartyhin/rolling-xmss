# rolling-xmss

A hash-based (post-quantum) smart account for the EVM built from keccak256 only, with one tiny XMSS tree
per transaction.

**Status: research prototype. Not audited. The parameter analysis has not been reviewed by a
cryptographer. Do not put funds behind it.**

## The idea

* **Signature:** target-sum Winternitz under a Merkle tree. There are no checksum chains: the signer
  re-hashes the message with a randomizer until its digits sum to a fixed target, so the verifier always
  walks the same number of chain steps. Hash values are truncated keccak256.
* **Account:** transaction number `n` is signed by a leaf of tree `n`, and the signed message carries
  the root of tree `n + 1`, which becomes the owner key when the transaction lands. A tree has 4 leaves.
  They are the budget for replacing a pending transaction with a different one without reusing a
  one-time key.
* A public seed is sized for 2^20 one-time keys. The account groups its transactions into epochs of that
  many keys and derives a fresh seed for each epoch, so it never runs out and no seed is overused.
* The chain is the signer's state: the account stores one slot, root and nonce. The nonce is the tree
  index, so there is no leaf bitmap and no rotation transaction, and the signer never builds a big tree.
* The one unavoidable cost of short hash-based signatures is state: the signer must remember which keys
  it has used. Here that state is only an optimisation. The recovery key is FORS, the few-time scheme
  inside SLH-DSA, which needs no state at all, so an account can always be brought back from its seeds:
  short signatures every day, a stateless one for the bad day. The recovery key must come from a secret
  of its own, stored apart from the hot one.

## Numbers

The default parameter set is `ef`: every size is taken from the bounds of ePrint 2025/055, the paper that
proposes this family of signatures for Ethereum's post-quantum consensus. `l1` uses the 16-byte hash
values that the other EVM verifiers measured below use, and is kept for comparison.

Whole transaction (base cost and calldata included, empty inner call), `RollingAccount`, 4 leaves per tree:

| Profile | Hash bytes | Signature | Gas | Gas under Amsterdam rules |
|---|---|---|---|---|
| `ef` (default): every size from the bounds of ePrint 2025/055 | 26 | 990 B | 76,529 | 93,080 |
| `ef 12`: the same for 2^12 one-time keys per seed instead of 2^20 | 24 | 915 B | 75,352 | 88,984 |
| `l1`: 16-byte hash values, as SLH-DSA-128 | 16 | 572 B | 67,319 | 69,819 |

The profiles rest on different assumptions about the hash, not on different known attacks. What each
one gives, term by term, is in [docs/SECURITY.md](docs/SECURITY.md); `python tools/security_bounds.py ef`
prints it.

### After Amsterdam the signature size is the price

The Amsterdam rules are live on Sepolia. Measured there on 2026-12-05 with plain transactions to self: an
empty one costs 12,000 gas, one with 1,000 zero bytes 76,000 and one with 1,000 non-zero bytes 76,000.
A transaction pays at least 64 gas for every byte of calldata, whatever the byte.

A direct `execute` in the `ef` profile carries 1,220 bytes of calldata and costs 15,000 + 64 x 1,220 =
93,080 gas, on Sepolia and in the local tests alike. That is the floor: the 185 hash-chain steps and the
storage write fit under it and cost nothing extra. Two consequences:

* For a hash-based account the number to minimise is now bytes, not verification gas. A 4,164-byte
  stateless signature costs 266,496 gas in bytes alone, before anything is verified.
* The comparison below prices signature bytes at 16 gas, the old rule. Under the new one the distance
  between short and long signatures is four times larger.

Several calls can share one signature: `executeBatch` with two calls costs 84,578 gas, against 153,058
for two separate transactions. A batch is atomic.

The signer can trade its own work for gas. The target sum is the largest one it hits within a chosen
number of expected tries; a higher target means fewer chain steps on chain. Measured in profile `l1`
under the old rules:

| Signer tries (`--tries`) | Verifier steps | Whole transaction (`l1`) |
|---|---|---|
| 2^12 (default) | 166 | 67,319 |
| 2^16 | 145 | 65,590 |
| 2^20 (about one second per signature on a laptop) | 128 | 64,150 |

ePrint 2025/1332 chooses its target sums the same way. More tries need a slightly longer randomizer, which
the generator accounts for. Where the calldata floor already decides the price, fewer steps save nothing.

Through ERC-4337 (`RollingAccount4337`, real EntryPoint v0.7 bytecode, profile `ef`):

| What | Gas | Amsterdam rules |
|---|---|---|
| `validateUserOp` with prefund, as a transaction from the EntryPoint | 81,035 | 127,896 |
| `handleOps` with one user operation, empty inner call, steady state | 122,629 | 145,229 |
| `handleOps`, first operation of an account, inner call writing storage | 201,906 | 563,886 |
| for comparison: the same steady-state operation from a minimal ECDSA account | 78,857 | 93,357 |

The post-quantum signature adds about 44,000 gas to a user operation, 55% over the leanest ECDSA account
that can be written (`test/utils/EcdsaAccount.sol`: one immutable owner, no storage). With `l1` the
steady-state operation costs 113,209 (135,809 under Amsterdam rules).

On the live Sepolia network (2026-12-05, this code, profile `ef`) the factory is at
`0x89f702c72bde243af3dfe1f15ecaba0988941267` and an account made by it at
`0xb3C00E132f3b7AAa34701811f7eADf0Fca6179dc`. Creating the account cost 531,462 gas, its first user
operation 350,392, a steady-state one 154,516, a direct `execute` 93,080 and a recovery with the
stateless key 369,560. Transaction hashes are in [docs/TESTNET.md](docs/TESTNET.md).

Creating an account. Deploying the full contract costs about 1.6 million gas under the old rules and
11 million under Amsterdam's. `RollingAccountFactory` makes 130-byte clones instead, which read their
parameters from their own code:

| | Old rules | Amsterdam rules |
|---|---|---|
| Create an account through the factory | 112,116 | 531,566 |
| `execute` through a clone (direct account: 76,529 / 93,080) | 79,752 | 93,080 |
| `handleOps` through a clone, steady state | 126,365 | 149,665 |

A clone pays about 3,200 gas per transaction for the delegate call under the old rules, and nothing where
the calldata floor decides. Its address is known before it exists.

Recovery, the stateless path: a FORS signature is 5,432 bytes and `recover` costs 239,630 gas as a whole
transaction (369,560 under Amsterdam rules), almost all of it the price of the bytes. It is the rare
operation: a stuck tree or a lost wallet file.

The account writes one existing storage slot per transaction and creates no state, so the higher price
Amsterdam puts on state creation does not reach it; what it pays more for is calldata.

The signer needs about 10,000 hashes per transaction with 4-leaf trees (`signer cost 2`): 2,250 to derive
the next tree, 5,000 to find the randomizer, 2,600 to sign. A design with one tree of 1,024 leaves needs
more than half a million hashes before its first signature. At the roughly 5,800 hashes per second that
the SPHINCS- project reports for a Ledger Nano S+, that is about 1.7 seconds per transaction against 90
seconds or more of key generation. This is an estimate from hash counts, not a measurement on a device.

Verification alone is 27.5k gas (25k with `l1`). A comparison with other hash-based verifiers, all
measured in one stand, is in [bench/](bench/README.md). This repository appears twice: with the default
208-bit hash values, and with 128-bit values, the length the other projects use.

![Gas to verify one hash-based signature on the EVM](docs/img/bench.png)

The two conventions disagree on how much to subtract for reduction loss. The `ef` profiles take the
formulas from the scripts that accompany ePrint 2025/055 (`b-wagn/hashsig-parameters`). On the EVM the
conservative choice costs no execution to speak of, because keccak256 costs the same for any input up
to 64 bytes; it costs bytes.

## Layout

| Path | What |
|---|---|
| `src/libraries/TSXMSS.sol` | the verifier of the everyday signatures (Yul) |
| `src/libraries/TSFORS.sol` | the verifier of the stateless recovery key (Yul) |
| `src/libraries/TSParams.sol`, `signer/src/ts_params.rs` | parameter set, generated by `tools/profile.py` |
| `src/accounts/RollingAccount.sol` | account with one small tree per transaction, batches and a stateless recovery key |
| `src/accounts/RollingAccount4337.sol` | the same account behind an ERC-4337 EntryPoint (v0.7) |
| `src/accounts/RollingAccountClone.sol`, `src/factory/RollingAccountFactory.sol` | cheap per-user accounts: ERC-1167 clones with their parameters in the code |
| `src/interfaces/IAccount.sol` | the ERC-4337 account interface |
| `src/interfaces/IRollingKeyAccount.sol`, `docs/ERC-DRAFT.md` | a scheme-neutral interface for accounts with one-time keys, and a draft standard: what the account must bind and what a wallet must never do |
| `src/accounts/TreeAccount.sol` | earlier design: one tree of 2^h leaves, leaf counter, explicit rotation |
| `signer/` | Rust signer, reference verifier and a stateful wallet (`wallet-*` commands) |
| `script/Demo4337.s.sol`, `docs/TESTNET.md` | deploy the ERC-4337 account and send one user operation |
| `docs/SPEC.md` | byte-level specification of the signature scheme |
| `docs/SECURITY.md`, `tools/security_bounds.py` | the scheme against the papers it comes from, and the bound of ePrint 2025/055 evaluated for each profile |
| `tools/ref_verify.py` | a second verifier written from the specification alone, with its own Keccak-256, run against the signer's vectors |
| `test/unit/` | tests of the verifier and the accounts; `test/vectors/` holds the signer's vectors |
| `test/integration/` | the ERC-4337 account driven by the EntryPoint's mainnet bytecode (`test/fixtures/`) |
| `bench/` | one stand for comparing verifiers |
| `audits/` | Slither and Aderyn reports with a triage of every finding |
| `src/reference/`, `test/reference/` | the starting point: plain WOTS+ with checksum chains and 32-byte hashes, XMSS and an account on top, written the obvious way. Kept as the baseline: an `execute` of that account costs 468,450 gas |

## Run

    cd signer && cargo build --release && ./target/release/signer selftest && cd ..
    forge test -vv

The account tests call the signer through FFI, so it has to be built first.

Switching the parameter set:

    python tools/profile.py l1
    cd signer && cargo build --release && ./target/release/signer ts-vectors ../test/vectors && cd ..
    forge test

`python tools/profile.py ef` restores the default. `--tries N` sets the signer's expected tries to 2^N.

## Checks

    forge fmt --check src/libraries src/accounts src/factory src/interfaces test/unit test/integration test/utils bench/test script
    forge lint src/accounts src/libraries src/interfaces src/factory
    python tools/ref_verify.py        # second verifier, written from docs/SPEC.md, against the vectors
    python tools/ref_verify.py fuzz 2000 7   # the same on random valid and damaged signatures
    python tools/security_bounds.py ef   # the bound of ePrint 2025/055 for a profile

Static analysis reports and the reasoning for every accepted finding are in [audits/](audits/README.md).

## Known gaps

* The recovery key is only as cold as its secret. The contract cannot tell whether it was derived from
  the same secret seed as the hot keys; if it was, recovery protects against a stuck tree but not against
  a stolen hot signer.
* The signer's wallet commands keep state and write it to disk before releasing a signature, but the
  secret seed sits in the wallet file in the clear. It is a test tool, not a key store.
* ERC-4337 support is tested against the EntryPoint v0.7 bytecode in a local EVM, not with a bundler:
  the validation rules of ERC-7562 are followed by construction (own storage only) but not checked by a
  simulator. No EIP-8141 integration, no hardware signer.
* No ERC-1271. A one-time key that signs an off-chain message is spent without the chain knowing.
* The security analysis in [docs/SECURITY.md](docs/SECURITY.md) is the author's reading of the papers.
  Two steps in it are arguments rather than citations: that chaining many small trees under one seed
  loses nothing beyond what the hypertree argument loses, and that deriving consecutive randomizer
  candidates from one PRF output does not weaken the bound. The default `ef` profile gives about 138
  classical and 65 quantum bits under the proof of ePrint 2025/055 as written. The `l1` profile gives
  about 93 and 25 under that proof; it reaches 122 and 58 only under the multi-target assumption that
  SLH-DSA also relies on.
* The scheme is stateful for everyday use. A hot wallet run from one file on two devices at once, or a
  bug in the signer, can make a one-time key sign twice; nothing on chain can prevent that. Losing the
  wallet file is not in this class: `signer wallet-restore` rebuilds it from the seeds, the rebuilt
  wallet assumes every key of the current tree was used, and one `recover` moves the account on.
* The recovery key keeps full strength for 16 recoveries (128 bits; 112 at 32, 96 at 64). There is no way
  yet to replace it with a fresh one.
