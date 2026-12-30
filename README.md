# rolling-xmss

[![tests](https://github.com/artemmartyhin/rolling-xmss/actions/workflows/test.yml/badge.svg)](https://github.com/artemmartyhin/rolling-xmss/actions/workflows/test.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Solidity 0.8.28](https://img.shields.io/badge/Solidity-0.8.28-363636?logo=solidity)](foundry.toml)
[![live on Sepolia](https://img.shields.io/badge/Sepolia-live-627EEA?logo=ethereum&logoColor=white)](https://sepolia.etherscan.io/address/0x5Fb96F8d99D6896EDe86b28D1d5A1a7845A62AB2)
[![wallet in a browser tab](https://img.shields.io/badge/wallet-opens%20in%20a%20tab-f0570e)](https://artemmartyhin.github.io/rolling-xmss/)
[![article on HackMD](https://img.shields.io/badge/article-HackMD-4A4A4A?logo=hackmd&logoColor=white)](https://hackmd.io/CeyPQIFgR66dk_pVIkLZJA)
[![discussion on Ethereum Magicians](https://img.shields.io/badge/discussion-Ethereum%20Magicians-6C3FC5)](https://ethereum-magicians.org/t/eip-8141-frame-transaction/27617/226)
[![X: @martiukhin](https://img.shields.io/badge/X-%40martiukhin-000000?logo=x&logoColor=white)](https://x.com/martiukhin)

A post-quantum smart account for the EVM. Its signatures are hash-based and need nothing but keccak256;
every transaction is signed by a tiny XMSS tree of its own.

**The cheapest post-quantum account on Ethereum today: a 572-byte signature, 69,879 gas for a whole transaction.**

| | |
|---|---|
| A whole transaction, called directly | 69,879 gas under the Amsterdam rules, which are live on Sepolia; 67,379 under the rules before them |
| Signature | 572 bytes, where Falcon-512 takes 666 and ML-DSA-44 2,420 |
| A user operation through ERC-4337 | 135,899 gas, where the leanest ECDSA account pays 93,357 |
| An EIP-8141 frame transaction | 70,722 gas, where the post-quantum scheme the EIP builds in pays 513,009 |
| With every size at 160 bits, [the level proposed for all of Ethereum](https://ethereum-magicians.org/t/30775) | an 872-byte signature, 86,936 gas for a whole transaction (parameter set `s160`) |
| Verification, next to other hash-based verifiers | the account's 572-byte signature: 31,454 gas with its bytes, where the one-key signature of E-SHRINCS, verified by code written here from its specification, costs 1.2 times as much (37,592). With a tree of 1,024 keys: 35,379, where the closest such verifier costs 1.7 times as much (61,415) |
| Verification, next to the fastest Solidity verifier of Falcon-512 | 10 times cheaper |
| In a browser | [a wallet that opens in a tab](https://artemmartyhin.github.io/rolling-xmss/), on Sepolia: it makes its keys in the page, signs with the signer's own code compiled to WebAssembly and sends through a public ERC-4337 bundler |
| On chain | [an account on Sepolia](https://sepolia.etherscan.io/address/0x5Fb96F8d99D6896EDe86b28D1d5A1a7845A62AB2) that has run every path: creation, user operations, a direct call, a recovery |

How each figure was measured and what it leaves out is under [Numbers](#numbers). The account's own
figures are written by tests and held in CI; the comparison with other projects is measured by hand in
[bench/](bench/README.md).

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

There are three parameter sets. `l1`, the default, uses 16-byte hash values, the length SLH-DSA-128 and the other EVM
verifiers measured below use. `s160` is the same design one level up: every size that is 128 bits in `l1`
is 160 bits, the level [proposed as Ethereum's long-term one](https://ethereum-magicians.org/t/30775); it costs 300 more bytes per
signature. `ef` takes every size from the bounds of ePrint 2025/055, the paper that
proposes this family of signatures for Ethereum's post-quantum consensus; it is the conservative option
and costs 418 more bytes per signature. The difference between them is which assumption about the hash
the security argument needs, not a known attack: see [docs/SECURITY.md](docs/SECURITY.md).

### A direct call

A whole transaction, with the base cost and the calldata, making an empty inner call. `RollingAccount`,
4 leaves per tree. "Amsterdam rules" are the gas rules of the Amsterdam upgrade, live on Sepolia; the
other column is the rules before it.

| Parameter set | Hash bytes | Signature | Gas | Gas under Amsterdam rules |
|---|---|---|---|---|
| `l1` (default): 16-byte hash values, as SLH-DSA-128 | 16 | 572 B | 67,379 | 69,879 |
| `s160`: every size of `l1` scaled from 128 to 160 bits | 20 | 872 B | 78,749 | 86,936 |
| `ef`: every size from the bounds of ePrint 2025/055 | 26 | 990 B | 76,611 | 93,080 |
| `ef 12`: the same for 2^12 one-time keys per seed instead of 2^20 | 24 | 915 B | 75,448 | 88,984 |

`python tools/security_bounds.py l1` prints what a parameter set gives, term by term.

Anyone may relay a direct call, and whoever relays chooses its gas. The key rolls before the call and
stays rolled if the call fails, so a relayer could give enough gas for the signature check and too little
for the call, and spend the key on a call that never had a chance. The owner therefore signs a gas floor
with every direct call: the gas the account must still have when it makes the call, or the whole
transaction reverts and the signature stays good. The floor sits in the low 32 bits of the word that
carries the next root, which are free in every parameter set, so it adds no calldata. The figures above
are of calls that sign one. The floor was added after [Zealynx pointed out the gap](https://ethereum-magicians.org/t/30969/2);
the ERC-4337 and frame-transaction paths never had it, their gas is under the signature already.

### After Amsterdam the signature size is the price

The Amsterdam rules are live on Sepolia. Measured there on 2026-12-05 with plain transactions to self: an
empty one costs 12,000 gas, one with 1,000 zero bytes 76,000 and one with 1,000 non-zero bytes 76,000.
A transaction pays at least 64 gas for every byte of calldata, whatever the byte.

A direct `execute` with `ef` carries 1,220 bytes of calldata and costs 15,000 + 64 x 1,220 =
93,080 gas, on Sepolia and in the local tests alike. That is the floor: the hash-chain steps and the
storage write fit under it and cost nothing extra. With `l1` the same call carries 804 bytes, its floor
is 66,456, and it costs 69,879: just above. With `s160` it carries 1,124 bytes and costs exactly its
floor, 15,000 + 64 x 1,124 = 86,936. Two consequences:

* For a hash-based account the number to minimise is now bytes, not verification gas. A 4,164-byte
  stateless signature costs 266,496 gas in bytes alone, before anything is verified.
* This is what makes the conservative parameters expensive. Before the floor, longer hash values were
  nearly free on the EVM, because keccak256 costs the same for any input up to 64 bytes. Now `s160`
  costs 17,000 gas more per direct call than `l1`, and `ef` 23,000.

The account writes one existing storage slot per transaction and creates no state, so the higher price
Amsterdam puts on state creation does not reach it.

### Several calls under one signature

`executeBatch` with two calls costs 75,400 gas, against 134,758
for two separate transactions. A batch is atomic.

### The signer's work for gas

The signer can trade its own work for gas. The target sum is the largest one it hits within a chosen
number of expected tries; a higher target means fewer chain steps on chain:

| Signer tries (`--tries`) | Verifier steps | Whole transaction |
|---|---|---|
| 2^12 (default) | 166 | 67,379 |
| 2^16 | 145 | 65,590 |
| 2^20 (about one second per signature on a laptop) | 128 | 64,150 |

ePrint 2025/1332 chooses its target sums the same way. More tries need a slightly longer randomizer, which
the generator accounts for. The last two rows were measured before the account gained its wallet-facing
view functions and the gas floor of a direct call, and are about a hundred gas low.

### Through ERC-4337

`RollingAccount4337` under the EntryPoint v0.7 bytecode from mainnet:

| What | Gas | Amsterdam rules |
|---|---|---|
| `validateUserOp` with prefund, as a transaction from the EntryPoint | 71,803 | 101,272 |
| `handleOps` with one user operation, empty inner call, steady state | 113,299 | 135,899 |
| `handleOps`, first operation of an account, inner call writing storage | 192,552 | 554,532 |
| the same steady-state operation with `s160` | 124,673 | 147,273 |
| the same steady-state operation with `ef` | 122,629 | 145,229 |
| for comparison: the same steady-state operation from a minimal ECDSA account | 78,857 | 93,357 |

The post-quantum signature adds about 34,000 gas to a user operation, 44% over the leanest ECDSA account
that can be written (`test/utils/EcdsaAccount.sol`: one immutable owner, no storage); with `ef` it adds
44,000, or 55%. Here `s160` costs more than `ef`: a user operation is not priced by its calldata floor, so
the 218 chain steps of 40 chains count, against 185 steps of 35.

### On Sepolia

On the live Sepolia network every path of the account has run with `l1` and with `ef` (2026-12-05; since
then the contracts have been tidied without a change in behaviour, and the direct call has gained the
gas floor described above, which went to Sepolia separately, see the end of this section):
creation, user operations, a direct call and a recovery with the stateless key. For `l1` the factory is at
`0x2ee03f0c85c7ea98ee7f9d71a50e0b13bbd5c4fe` and an account at
`0x5Fb96F8d99D6896EDe86b28D1d5A1a7845A62AB2`: 531,198 gas to create, 340,934 for its first user operation,
145,106 for a steady-state one, 72,541 for a direct `execute` and 236,440 for a recovery. For `ef` the
account is `0xb3C00E132f3b7AAa34701811f7eADf0Fca6179dc`: 154,516, 93,080 and 369,560 for the last three.
The current code, with the gas floor, went to Sepolia on 2026-12-26 (factory
`0xb05532a7804a8cdc18d187d6cd5df76865c0fff0`). There a call signed with a floor of 1,000,000 gas reverted
when it was relayed with 300,000 and landed, with the same signature, when it was relayed with 1,300,000.
On 2026-12-28 a wallet in a browser tab ([`web/`](web), [open it](https://artemmartyhin.github.io/rolling-xmss/)) made a new account behind the factory
`0xa7963771151149b59b2712caa0ee4fe2719305b4` and sent its operations through the public endpoints of two
bundlers, Pimlico and Candide: 657,252 gas for the first one, which creates the account, and 125,387 for
a steady-state one. Transaction hashes are in [docs/TESTNET.md](docs/TESTNET.md).

### As an EIP-8141 frame transaction

As the sender of an EIP-8141 frame transaction (experimental, measured on the executable specification
of the Bogota devnet, see [frames/README.md](frames/README.md)) the account pays for itself and needs no
EntryPoint: 70,722 gas for the signature's proof frame, validation, the key roll and one call. On the same
specification the same call costs 21,809 gas from an ECDSA account and 513,009 from an account on
leanSPHINCS, the post-quantum scheme the EIP builds in.

That account is `RollingAccountFramesOnly`: 868 bytes of Yul that send frame transactions and do nothing
else. Validation in it makes no call, which is what the EIP's public mempool asks of a sender. The mempool
also admits only verifiers the protocol builds in, so today these transactions still need a builder or a
private pool. `RollingAccountFrames`, the Solidity account with the frame path added, pays 75,998 gas for
the same transaction, and with `s160` 87,474, of which 36,000 for the proof frame. The `s160` figure was
measured once, the same way; CI fills the frame tests for `l1` only.

What if the protocol checked the signature itself, as it does for leanSPHINCS? No such verifier exists or
has been proposed. As an experiment, `frames/native/` adds one to a copy of the specification, and
the same transaction then costs 57,292 gas with `l1` and 77,772 with `s160`. Both are the price of the
transaction's bytes alone: the signature check, the validation and the key roll fit under it. See
[frames/README.md](frames/README.md#if-the-scheme-were-built-in).

As a key type of the Keystore of EIP-8571 the same transaction costs 189,537 gas, against 70,722 from the
account's own code. The Keystore is a draft of one shared contract for the keys of every account, in which
a new key type is meant to be one new contract, an authenticator, and no change to the account.
`frames/keystore/` has that contract for this key and runs it with the EIP's reference Keystore and a
143-byte wallet that has no code about one-time keys: the authenticator answers for a key only in a
transaction that also replaces its row. It works, and the price is the Keystore's layout, where a new key
is a new row and a new row is a new storage slot. A second authenticator leaves the row as it is and keeps
the key in one word of its own storage: 83,800 gas with the same wallet and the same unchanged Keystore.
What that one needs is a mempool rule the drafts do not have, for an authenticator that reads a slot. See
[frames/README.md](frames/README.md#as-a-key-type-of-the-keystore-eip-8571).

![Gas for one call sent as an EIP-8141 frame transaction](docs/img/frames.png)

### Creating an account

Deploying the full contract costs about 1.6 million gas under the old rules and
11 million under Amsterdam's. `RollingAccountFactory` makes 130-byte clones instead, which read their
parameters from their own code:

| | Old rules | Amsterdam rules |
|---|---|---|
| Create an account through the factory | 111,888 | 531,338 |
| `execute` through a clone (direct account: 67,379 / 69,879) | 70,487 | 73,487 |
| `handleOps` through a clone, steady state | 116,931 | 140,231 |

A clone pays 3,100 to 4,300 gas per transaction for the delegate call. Its address is known before it exists.

### Recovery

The stateless path: a FORS signature is 3,352 bytes and `recover` costs 156,340 gas as a whole
transaction (236,440 under Amsterdam rules, which is its calldata floor). With `ef` the signature is
5,432 bytes and the cost 239,630 (369,560). With `s160` the recovery key has 20 trees instead of 16:
5,228 bytes and 231,500 gas (357,272). It is the rare operation: a stuck tree or a lost wallet file.

### What the signer does

The signer needs about 8,000 hashes per transaction with 4-leaf trees (`signer cost 2`): 2,055 to derive
the next tree, 3,800 to find the randomizer, 2,400 to sign. A design with one tree of 1,024 leaves needs
526,000 hashes before its first signature. At the roughly 5,800 hashes per second that the SPHINCS-
project reports for a Ledger Nano S+, that is about 1.4 seconds per transaction against 90 seconds of
key generation. This is an estimate from hash counts, not a measurement on a device.

### Against other verifiers

Verification alone is 22,302 gas for the account's own signature, a tree of four keys.
In a tree of 1,024 keys it is 24,179 gas (26,498 with `ef`). A comparison with other
hash-based verifiers, all measured in one harness, is in [bench/](bench/README.md). This repository
appears three times. The first row is the signature the account sends: 572 bytes, four keys per
transaction. The other two put the same verifier under a tree of 1,024 keys, the size QVault and Quanta
use, with the default 128-bit hash values and with the 208-bit values of `ef`.

![Gas to verify one hash-based signature on the EVM](docs/img/bench.png)

The design closest to this account is [E-SHRINCS](https://ethereum-magicians.org/t/30740), a proposal
for a new transaction type: one one-time key per transaction with no spare, and a stateless key behind
it. It ships a client patch and no contract. Its one-time signature, written here from its specification
and put in a contract account of the same shape, costs 76,194 gas for the same transaction under the
Amsterdam rules, against 69,879, and 73,694 against 67,379 under the rules before them. That is with its
key commitment cut to share a storage slot with the nonce: as specified it costs 89,403 and 78,803. Built
into a client, the proposal gives its own figure as 55,624 gas. The three differences behind these
figures are [on the same page](bench/README.md#the-closest-design-as-a-whole-transaction).

The same page compares it with the fastest Solidity verifiers of the lattice schemes, built the way their
authors ship them. Without a precompile the cheapest of them, Falcon-512, verifies in 344,168 gas, 14
times more. With a precompile the price of a post-quantum transaction is its signature bytes: 666 for
Falcon-512, 2,420 for ML-DSA-44, 572 for this account.

![Gas to verify one post-quantum signature on the EVM, without precompiles](docs/img/bench_pq.png)

## Layout

| Path | What |
|---|---|
| `src/libraries/TSXMSS.sol` | the verifier of the everyday signatures (Yul) |
| `src/libraries/TSFORS.sol` | the verifier of the stateless recovery key (Yul) |
| `src/libraries/TSParams.sol`, `signer/src/ts_params.rs` | parameter set, generated by `tools/profile.py` |
| `src/accounts/RollingAccount.sol` | account with one small tree per transaction, batches and a stateless recovery key |
| `src/accounts/RollingAccount4337.sol` | the same account behind an ERC-4337 EntryPoint (v0.7) |
| `src/accounts/RollingAccountClone.sol`, `src/factory/RollingAccountFactory.sol` | cheap per-user accounts: ERC-1167 clones with their parameters in the code |
| `frames/RollingAccountFramesOnly.yul`, `src/accounts/RollingAccountFrames.sol`, `src/verifiers/`, `frames/` | experimental: the account as a sender of EIP-8141 frame transactions, where validation cannot write. A frames-only account in Yul, and the Solidity account with the frame path added. Both run on the executable specification of the Bogota devnet: 70,722 gas for a transaction with one call; see [frames/README.md](frames/README.md) |
| `frames/keystore/`, `src/keystore/Keystore.sol`, `script/KeystoreFixture.s.sol` | an experiment on top of that: the key as a row of the Keystore of EIP-8571 (a draft), with an authenticator that insists on the key change and a wallet that knows nothing about it. Runs on the same specification |
| `frames/native/`, `script/NativeFixture.s.sol` | an experiment on top of that: a patch that builds the signature check into the executable specification as a protocol verifier, and the test that measures the account on it. Not part of EIP-8141 |
| `src/interfaces/IAccount.sol` | the ERC-4337 account interface |
| `src/interfaces/IRollingKeyAccount.sol`, `docs/ERC-DRAFT.md` | a scheme-neutral interface for accounts with one-time keys, and the draft of ERC-8593, pull request 2440 in `ethereum/ERCs`: what the account must bind and what a wallet must never do. Its links to other EIPs are relative to that repository |
| `signer/` | Rust signer and reference verifier (`ts.rs`, `fors.rs`), a stateful wallet (`wallet.rs`, the `wallet-*` commands): sealed secret, integrity code, lock, split for a second device, and the generator of the test vectors (`vectors.rs`) |
| `script/Demo4337.s.sol`, `docs/TESTNET.md` | deploy the ERC-4337 account and send one user operation |
| `docs/SPEC.md` | byte-level specification of the signature scheme |
| `docs/SECURITY.md`, `tools/security_bounds.py` | the scheme against the papers it comes from, and the bound of ePrint 2025/055 evaluated for each parameter set |
| `test/formal/`, `docs/FORMAL.md`, `tools/formal.py` | 13 properties of the account's logic, proved symbolically for every answer a signature verifier could give, and a mutation run that checks the properties notice 18 planted bugs |
| `tools/ref_verify.py` | a second verifier written from the specification alone, with its own Keccak-256, run against the signer's vectors |
| `tools/bundler_op.py` | sends a user operation of a deployed account through a public ERC-4337 bundler |
| `web/` | the wallet in a browser: the signer's own code compiled to WebAssembly, the one-time-key rules on IndexedDB, the account as a [viem](https://viem.sh) smart account, and a page that sends its transactions through a public bundler on Sepolia |
| `test/unit/` | tests of the verifier and the accounts; `test/vectors/` holds the signer's vectors |
| `test/integration/` | the ERC-4337 account driven by the EntryPoint's mainnet bytecode (`test/fixtures/`) |
| `bench/` | one harness for comparing verifiers |
| `gas/` | every figure the tests measure, per set of gas rules and per parameter set; CI fails if one moves |
| `audits/` | Slither and Aderyn reports of 3 December 2026 with a triage of every finding. They predate the frame-transaction code |
| `earlier/`, `test/earlier/` | not part of the account: the plain WOTS+ and XMSS the project started from, and `TreeAccount`, the one-big-tree design the rolling one replaced. Kept as baselines: an `execute` of the first account costs 468,450 gas |

## Run

    cd signer && cargo build --release && ./target/release/signer selftest && cd ..
    forge test -vv

The account tests call the signer through FFI, so it has to be built first. The gas figures are those of
Foundry 1.8.1 (`foundryup --install v1.8.1`), the version CI is fixed to: later versions report the gas of
a transaction before refunds, and the snapshot check described below will say so.

Switching the parameter set:

    python tools/profile.py ef
    cd signer && cargo build --release && cd ..
    ./signer/target/release/signer ts-vectors test/vectors
    ./signer/target/release/signer fors-vectors test/vectors
    forge script script/FramesFixture.s.sol
    forge test

`python tools/profile.py l1` restores the default, and `s160` is switched to the same way. `--tries N` sets the signer's expected tries to 2^N.

Every gas figure and signature size on this page that a test measures is written by that test to `gas/`:
one directory per set of gas rules, one file per parameter set. `forge test` rewrites the file of the
parameter set in force, so `git diff gas/` after a change shows what it cost. CI runs the tests with the
snapshot in check mode, for all three parameter sets, and `tools/check_figures.py` holds this page and the
other documents to the snapshot.

## Checks

    forge fmt --check src/libraries src/accounts src/verifiers src/factory src/interfaces test/unit test/integration test/utils bench/test script earlier/TreeAccount.sol test/earlier/TreeAccount.t.sol
    forge lint src/accounts src/libraries src/verifiers src/interfaces src/factory --deny warnings
    cd signer && cargo fmt --check && cargo clippy --release -- -D warnings && cargo test --release && cd ..
    python tools/formal.py            # symbolic checks of the account's logic (needs halmos)
    python tools/ref_verify.py        # second verifier, written from docs/SPEC.md, against the vectors
    python tools/ref_verify.py fuzz 2000 7   # the same on random valid and damaged signatures
    forge test --gas-snapshot-check=true --gas-snapshot-emit=false   # no measured figure has moved
    python tools/check_figures.py     # the documents quote the measured figures
    python tools/bench_chart.py       # redraw the charts from bench/README.md and the pinned frame figures
    python tools/security_bounds.py l1   # the bound of ePrint 2025/055 for a parameter set

Static analysis reports of an earlier version of the code, with the reasoning for every accepted finding,
are in [audits/](audits/README.md). They predate the frame-transaction account and its verifiers.

## Known gaps

* The recovery key is only as cold as its secret. The contract cannot tell whether it was derived from
  the same secret seed as the hot keys; if it was, recovery protects against a stuck tree but not against
  a stolen hot signer.
* The signer's wallet is a command-line tool, not a product. It seals the secret under a password, signs
  its state so that an edited file is refused, locks the file while signing, reports when the account
  moved without it, and can be split so that two devices never share a one-time key. Its keys are made
  for one chain and, after the first tree, for one account, so a secret seed used on several chains has no
  one-time key twice ([docs/SECURITY.md](docs/SECURITY.md), "The same seeds on two chains"). What it
  cannot do is in the item on stateful signing below. There is no hardware signer. The wallet in a browser
  ([`web/`](web)) is for the test network only: it keeps its seeds in the browser's storage without a
  password.
* ERC-4337 support is tested against the EntryPoint v0.7 bytecode in a local EVM and on Sepolia, where
  two public bundlers accepted and included the account's operations
  ([docs/TESTNET.md](docs/TESTNET.md)). The validation rules of ERC-7562 are followed by construction
  (own storage only); how much of them a public bundler endpoint enforces cannot be seen from outside.
  The EIP-8141 variant runs on the executable specification of that EIP's devnet, not on a
  client or a network, and the public mempool rules of the EIP's current text do not admit it: they allow
  only the protocol's own signature verifiers.
* No ERC-1271. A one-time key that signs an off-chain message is spent without the chain knowing.
* The symbolic checks cover the account's logic for any verifier. The verifiers themselves, the Yul that
  hashes, are tested and compared across three implementations, not proved.
* The security analysis in [docs/SECURITY.md](docs/SECURITY.md) is the author's reading of the papers.
  Two steps in it are arguments rather than citations: that chaining many small trees under one seed
  loses nothing beyond what the hypertree argument loses, and that deriving consecutive randomizer
  candidates from one PRF output does not weaken the bound. Under the proof of ePrint 2025/055 as written,
  the default `l1` set gives about 93 classical and 25 quantum bits; it reaches 122 and 58 only under
  the multi-target assumption that SLH-DSA also relies on. `s160` gives 124 and 41 under the proof as
  written, 154 and 74 under that assumption. The `ef` set gives 138 and 65 under the proof as written.
* The scheme is stateful for everyday use. A raw copy of a wallet file, or an old backup put back, signs
  with the same one-time keys as the original, and so can a bug in the signer; nothing on chain can
  prevent that. Two devices are safe only when the second file was made with `wallet-split`. Losing the
  wallet file is not in this class: `signer wallet-restore` rebuilds it from the seeds, which
  `wallet-export` prints for writing down. The rebuilt wallet checks its transaction number against the
  key in force on chain, assumes every key of the current tree was used, and one `recover` moves the
  account on. A wallet that was one half of a split must be restored with the leaves it owned.
* The recovery key keeps full strength for 16 recoveries (128 bits; 112 at 32, 96 at 64). There is no way
  yet to replace it with a fresh one.
