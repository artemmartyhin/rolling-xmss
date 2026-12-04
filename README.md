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
* The chain is the signer's state: the account stores one slot, root and nonce. The nonce is the tree
  index, so there is no leaf bitmap and no rotation transaction, and the signer never builds a big tree.
* A cold recovery tree installs a new root if a tree gets stuck or the hot signer loses its state. Its keys
  must come from a secret seed of their own, stored apart from the hot one.

## Numbers

Whole transaction (21,000 base and calldata included, empty inner call), `RollingAccount`, 4 leaves per tree:

| Profile | Hash bytes | Signature | Gas |
|---|---|---|---|
| `l1`: NIST level 1 convention, as SLH-DSA-128 | 16 | 564 B | 66,945 |
| `ef 12`: bounds of ePrint 2025/055, 2^12 one-time keys per seed | 24 | 914 B | 75,100 |
| `ef 20`: same, 2^20 one-time keys per seed | 26 | 989 B | 76,347 |

Several calls can share one signature: `executeBatch` with two calls costs 75,041 gas, against 133,890
for two separate transactions. A batch is atomic.

The signer can trade its own work for gas. The target sum is the largest one it hits within a chosen
number of expected tries; a higher target means fewer chain steps on chain:

| Signer tries (`--tries`) | Verifier steps | Whole transaction (`l1`) |
|---|---|---|
| 2^12 (default) | 166 | 66,945 |
| 2^16 | 145 | 65,183 |
| 2^20 (about one second per signature on a laptop) | 128 | 63,767 |

The default stays at 2^12 until the question below about the target sum is answered.

Through ERC-4337 (`RollingAccount4337`, real EntryPoint v0.7 bytecode, profile `l1`):

| What | Gas |
|---|---|
| `validateUserOp` with prefund, as a transaction from the EntryPoint | 71,422 |
| `handleOps` with one user operation, empty inner call, steady state | 112,847 |
| `handleOps`, first operation of an account, inner call writing storage | 192,172 |
| for comparison: the same steady-state operation from a minimal ECDSA account | 78,857 |

The post-quantum signature adds about 34,000 gas to a user operation, 43% over the leanest ECDSA account
that can be written (`test/utils/EcdsaAccount.sol`: one immutable owner, no storage). Under Amsterdam
rules the two cost 135,447 and 93,357.

On the live Sepolia network (2026-12-03, account `0x4381aa64C33df62B11ADAc71367a945B698b7F47`) a
steady-state user operation cost 143,560 gas and the account's first one 339,410; Sepolia now prices
state creation much higher than the local EVM used for the table above. Details and transaction hashes
are in [docs/TESTNET.md](docs/TESTNET.md).

Creating an account. Deploying the full contract costs about 1.6 million gas under the old rules and
11 million under Amsterdam's. `RollingAccountFactory` makes 131-byte clones instead, which read their
parameters from their own code:

| | Old rules | Amsterdam rules |
|---|---|---|
| Create an account through the factory | 114,527 | 536,207 |
| `execute` through a clone (direct account: 66,945 / 69,445) | 70,080 | 73,080 |
| `handleOps` through a clone, steady state | 116,576 | 139,876 |

A clone pays about 3,100 gas per transaction for the delegate call. Its address is known before it exists.

Under the gas rules of the Amsterdam upgrade (`FOUNDRY_PROFILE=amsterdam forge test`, the rules the live
Sepolia network applies) a direct `execute` costs 69,445 and a steady-state `handleOps` 135,447. The
account writes one existing storage slot per transaction and creates no state, so the upgrade's higher
price for state creation barely touches it.

The signer needs about 8,100 hashes per transaction with 4-leaf trees (`signer cost 2`): 2,055 to derive
the next tree, 3,700 to find the randomizer, 2,400 to sign. A design with one tree of 1,024 leaves needs
526,000 hashes before its first signature. At the roughly 5,800 hashes per second that the SPHINCS-
project reports for a Ledger Nano S+, that is about 1.4 seconds per transaction against 90 seconds of
key generation. This is an estimate from hash counts, not a measurement on a device.

Verification alone is 25k gas (27.5k with the conservative profiles). A comparison with other hash-based
verifiers, all measured in one stand, is in [bench/](bench/README.md):

![Gas to verify one hash-based signature on the EVM](docs/img/bench.png)

The two conventions disagree on how much to subtract for reduction loss. The `ef` profiles take the
formulas from the scripts that accompany ePrint 2025/055 (`b-wagn/hashsig-parameters`). On the EVM the
conservative choice is cheap because keccak256 costs the same for any input up to 64 bytes: longer
values only add calldata.

## Layout

| Path | What |
|---|---|
| `src/libraries/TSXMSS.sol` | the verifier (Yul) |
| `src/libraries/TSParams.sol`, `signer/src/ts_params.rs` | parameter set, generated by `tools/profile.py` |
| `src/accounts/RollingAccount.sol` | account with one small tree per transaction, batches and a recovery tree |
| `src/accounts/RollingAccount4337.sol` | the same account behind an ERC-4337 EntryPoint (v0.7) |
| `src/accounts/RollingAccountClone.sol`, `src/factory/RollingAccountFactory.sol` | cheap per-user accounts: ERC-1167 clones with their parameters in the code |
| `src/interfaces/IAccount.sol` | the ERC-4337 account interface |
| `src/accounts/TreeAccount.sol` | earlier design: one tree of 2^h leaves, leaf counter, explicit rotation |
| `signer/` | Rust signer, reference verifier and a stateful wallet (`wallet-*` commands) |
| `script/Demo4337.s.sol`, `docs/TESTNET.md` | deploy the ERC-4337 account and send one user operation |
| `docs/SPEC.md` | byte-level specification of the signature scheme |
| `test/unit/` | tests of the verifier and the accounts; `test/vectors/` holds the signer's vectors |
| `test/integration/` | the ERC-4337 account driven by the EntryPoint's mainnet bytecode (`test/fixtures/`) |
| `bench/` | one stand for comparing verifiers |
| `audits/` | Slither and Aderyn reports with a triage of every finding |
| `src/reference/`, `test/reference/` | the starting point: plain WOTS+ with checksum chains and 32-byte hashes, XMSS and an account on top, written the obvious way. Kept as the baseline that the 468k to 67k comparison refers to |

## Run

    cd signer && cargo build --release && ./target/release/signer selftest && cd ..
    forge test -vv

The account tests call the signer through FFI, so it has to be built first.

Switching the parameter set:

    python tools/profile.py ef 12
    cd signer && cargo build --release && ./target/release/signer ts-vectors ../test/vectors && cd ..
    forge test

`python tools/profile.py l1` restores the default. `--tries N` sets the signer's expected tries to 2^N.

## Checks

    forge fmt --check src/libraries src/accounts src/factory src/interfaces test/unit test/integration test/utils bench/test script
    forge lint src/accounts src/libraries src/interfaces src/factory

Static analysis reports and the reasoning for every accepted finding are in [audits/](audits/README.md).

## Known gaps

* The recovery tree is only as cold as its secret. The contract cannot tell whether the recovery keys were
  derived from the same secret seed as the hot ones; if they were, recovery protects against a stuck tree
  but not against a stolen hot signer.
* The signer's wallet commands keep state and write it to disk before releasing a signature, but the
  secret seed sits in the wallet file in the clear. It is a test tool, not a key store.
* The account does not enforce a lifetime limit per seed, which the `ef` profiles assume.
* ERC-4337 support is tested against the EntryPoint v0.7 bytecode in a local EVM, not with a bundler:
  the validation rules of ERC-7562 are followed by construction (own storage only) but not checked by a
  simulator. No EIP-8141 integration, no hardware signer.
* No ERC-1271. A one-time key that signs an off-chain message is spent without the chain knowing.
* Open question about the parameters: whether a 128-bit message digest is enough when the randomizer is
  a PRF of the secret seed, or the 138-bit bound of ePrint 2025/055 applies.
* The target sum: in the formulas of `b-wagn/hashsig-parameters` the number of signer tries enters only
  the required length of the randomizer (`lower_bound_rand_len_target_sum`), not the message hash length.
  The `ef` profiles lengthen the randomizer with `--tries` accordingly; `l1` keeps 16 bytes. Whether a
  target sum far from the mean matters in any other way has not been checked against the paper itself.
