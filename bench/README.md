# One harness for post-quantum signature verifiers on the EVM

Every verifier is compiled with the same settings (solc 0.8.28, via_ir, optimizer 200 runs, the settings
most of these projects ship with) and measured with the same procedure.

    sh clone.sh                          # fetch the other projects at the measured commits into vendor/
    FOUNDRY_FFI=false forge test -vv     # run from this folder

Other projects' code is not part of this repository. Mind their licences (QVault is AGPL-3.0).

Two procedures, because the projects ship in two shapes:

* `test/Bench.t.sol`: library verifiers. gasleft() around the library call, signature already in calldata.
* `test/External.t.sol`: standalone verifier contracts. gasleft() around a STATICCALL to a warm address.

Inputs: valid signatures from each project's own fixtures where they exist (this repository, leanSphincs,
RivaLabs FORS+C). QVault and Quanta ship no fixtures usable here, so they get random chain values and
random messages, averaged over 64 runs: with a checksum the cost depends only on the digits, and random
digits walk as many steps as valid signatures do on average. QVault's own published figure (47,795)
falls inside the measured range (38,936 to 55,061). WOTS-39 (`test/Wots39.t.sol`) is measured the same way.
RivaLabs' WOTS+C ships no fixtures either: `test/WotsC.t.sol` holds a signer written from the verifier and
checks that the recovered address is the signer's and that a damaged signature recovers another one.
E-SHRINCS ships no contract at all, only a client patch: `rivals/EShrincs.sol` is a verifier written here
from section 4.2 of its specification, and `rivals/EShrincsSigner.sol` a signer written plainly from the
same text, against which the verifier is checked. Neither was run against the authors' test vectors.

Results on 2026-12-22. This repository is measured in two parameter sets: its default `l1`, with the
128-bit hash values that QVault, RivaLabs and leanSphincs also use (Quanta uses 256-bit values), and `ef`,
with 208-bit values sized by the bounds of ePrint 2025/055. The last column is the least a transaction pays for the
signature bytes under the Amsterdam rules, 64 gas per byte of calldata, before any verification.
The E-SHRINCS row was added on 2026-12-27.

| Verifier | Kind | Signature | Verify | Verify + 16 gas per signature byte | Signature bytes at 64 gas |
|---|---|---|---|---|---|
| rolling-xmss `l1`, tree of 4, the account's | four keys per transaction | 572 B | 22,302 | 31,454 | 36,608 |
| rolling-xmss `l1`, tree of 1,024 | stateful | 700 B | 24,179 | 35,379 | 44,800 |
| E-SHRINCS WOTS+C, w = 16 | one key per transaction, no tree | 546 B | 28,856 | 37,592 | 34,944 |
| rolling-xmss `ef`, tree of 1,024 | stateful | 1,198 B | 26,498 | 45,666 | 76,672 |
| QVault | stateful | 916 B | 46,759 | 61,415 | 58,624 |
| RivaLabs FORS+C | one key per transaction | 2,448 B | 33,124 | 72,292 | 156,672 |
| RivaLabs WOTS+C | one key per transaction, no tree | 468 B | 67,593 | 75,081 | 29,952 |
| leanSphincs-s (SPHINCS-) | stateless | 4,164 B | 40,216 | 106,840 | 266,496 |
| leanSphincs-f (SPHINCS-) | stateless | 4,660 B | 45,352 | 119,912 | 298,240 |
| leanSphincs (SPHINCS-) | stateless | 5,684 B | 54,434 | 145,378 | 363,776 |
| Quanta | stateful | 2,656 B | 122,440 | 164,936 | 169,984 |
| WOTS-39, w = 16 | one-time, no tree | 2,144 B | 505,230 | 539,534 | 137,216 |
| WOTS-39, w = 256 | one-time, no tree | 1,088 B | 6,536,457 | 6,553,865 | 69,632 |

Read the last column with care: with a tree of 1,024 keys QVault's signature is shorter than this
repository's in the `ef` set, because its hash values are 128 bits. At equal hash length (`l1`) it is
216 bytes longer. The account in this repository does not use a tree of 1,024: its trees have 4 leaves,
and its signatures are 990 bytes (`ef`) or 572 bytes (`l1`).

The shortest signature on this page is not this repository's. RivaLabs' WOTS+C is 468 bytes: one
target-sum Winternitz key per transaction with base 32, 16-byte values and no tree, so there is no
authentication path and no second key if a transaction has to be signed again. Its 403 chain steps cost
67,593 gas, which no calldata floor covers: the verification is paid on top of the bytes. Its authors
have since made FORS+C their main scheme; the verifier is taken from the commit their post links,
which no branch holds any more.

The E-SHRINCS row is the only one whose verifier is not its authors' code: they publish none, and the
one measured was written in this repository from their specification.
[E-SHRINCS](https://ethereum-magicians.org/t/30740) is the proposal closest to this repository's
account, and it has its own section [below](#the-closest-design-as-a-whole-transaction). Its authors
estimate the pure-EVM verification at about 40,000 gas with the signature's calldata at 16 gas per byte;
the verifier written here measures 37,592 by the procedure of this page, the call included. Its chains
are walked the way this repository walks its own, unrolled: with a plain loop it measured 43,408.

This repository has three rows. The two with a tree of 1,024 keys stand next to the schemes that have
such a tree, QVault and Quanta. The account does not use one: its tree has four keys, the first row, and
that is the row to hold against E-SHRINCS and RivaLabs, which sign one transaction with one key. With the
bytes at 16 gas it costs 31,454 and the E-SHRINCS verifier 37,592. At 64 gas per byte the two come to
58,910 and 63,800. The two are compared as accounts in the section below.

The rows of this repository are the external-call figure of `test/External.t.sol`, the higher of its two
procedures. To measure the `ef` row, switch the parameter set as the main README describes and run the
harness again.

![Gas to verify one hash-based signature on the EVM](../docs/img/bench.png)

The charts are drawn by `tools/bench_chart.py` from the tables on this page.

These schemes do different jobs: stateless signatures solve a harder problem than stateful ones.
With 10,000 optimizer runs RivaLabs' FORS+C verifies in 28,993 and this repository's `l1` set in 23,984.

## The closest design, as a whole transaction

E-SHRINCS and this repository's account do the same thing day to day: one one-time key is in force, every
transaction signs with it and installs the next, and a stateless key stands behind it. They differ in
three ways that show in the figures.

* E-SHRINCS is a transaction type. Its own figure, 55,624 gas for a transfer, is for a client with the
  proposal built in: its authors' patched go-ethereum, which was not run here. This account is a contract
  and needs no change to Ethereum.
* It keeps one key where this account keeps a tree of four. A transaction that has to be signed again,
  a fee bump for instance, goes through its stateless key: 7,804 bytes and about 517,000 gas by the
  proposal's own figures. This account signs it with a spare leaf, at the usual price.
* Its digits sum to 240, the average, so signing takes about 66 tries where this account's signer spends
  about 3,800 hashes on its randomizer, and verification takes 240 chain steps where this account
  takes 166.

So what does its everyday signature cost as a contract, the form that works today? Measured as
`RollingAccount.execute` is, one whole transaction with an empty call to a fresh address
(`test/rivals/EShrincs.t.sol` in the main project, under both sets of gas rules):

| Account | Signature | Rules before Amsterdam | Amsterdam rules |
|---|---|---|---|
| rolling-xmss, four keys per transaction | 572 B | 67,379 | 69,879 |
| E-SHRINCS's key, commitment cut to 24 bytes to share a slot with the nonce | 546 B | 73,694 | 76,194 |
| E-SHRINCS's key, 32-byte commitment as specified, nonce in a slot of its own | 546 B | 78,803 | 89,403 |

The account around the key is this repository's, with the same arguments and the same event as
`RollingAccount.execute`, and nothing the measured call does not need: no stateless fallback, no batch,
no gas floor. The proposal specifies a 32-byte key commitment and binds each key to the account's nonce,
which in a contract is a second storage slot, the last row. The row above it is not the proposal's
layout: it is the least such an account could pay.

## Lattice verifiers

The fastest Solidity verifiers of the NIST lattice schemes that I could find, measured on 2026-12-22.
They need solc 0.8.30 and their own build settings (via_ir, 1,000,000 optimizer runs), so they are not
compiled with the settings of this harness: each figure is what the project's own benchmark prints on this
machine, built the way its authors ship it. That is the most favourable setting for them.

    sh lattice.sh          # clones the two projects at the measured commits and runs their benchmarks

| Verifier | Scheme | Signature as the verifier takes it | Verify | Verify + 16 gas per signature byte | Signature bytes at 64 gas |
|---|---|---|---|---|---|
| ZKNOX ETHFALCON, `ZKNOX_falcon8` | Falcon-512 | 1,064 B | 344,168 | 361,192 | 68,096 |
| ZKNOX ETHFALCON, `ZKNOX_falcon1024` | Falcon-1024 | 2,088 B | 645,502 | 678,910 | 133,632 |
| ZKNOX ETHDILITHIUM, `ZKNOX_dilithium` | ML-DSA-44 | 2,420 B | 485,485 | 524,205 | 154,880 |
| ZKNOX ETHDILITHIUM, `ZKNOX_dilithium65` | ML-DSA-65 | 3,309 B | 594,655 | 647,599 | 211,776 |
| ZKNOX ETHDILITHIUM, `ZKNOX_dilithium87` | ML-DSA-87 | 4,627 B | 824,268 | 898,300 | 296,128 |
| Fireblocks `MLDSA44Verifier` | ML-DSA-44 | 2,420 B | 1,226,311 (authors' figure) | 1,265,031 | 154,880 |

Notes:

* The projects' own READMEs give 340,168 for Falcon-512 and 465,544 for ML-DSA-44 (a mean over 100
  signatures). The figures above are single known-answer vectors and are a few percent higher.
* Falcon: the verifier takes the signature expanded, a 40-byte salt and 512 coefficients of 16 bits. The
  compressed form of the standard is 666 bytes; decompressing it on chain costs about 548,000 gas more in
  the same benchmark. The public key is another 1,024 bytes, passed in calldata or kept in contract code.
* ML-DSA: the generic verifiers take the expanded public key in calldata, about 21,000 bytes for ML-DSA-44,
  which is not in the table. The project has a key-specific variant that stores the key once instead.
* All of these verifiers call a helper contract with a hand-written Keccak permutation for SHAKE256.
* Fireblocks' tests need the project's Python environment and were not rerun; its figure is quoted from
  its README. ZKNOX's ML-DSA-44 verifier builds on the same helper and is cheaper.

![Gas to verify one post-quantum signature on the EVM, without precompiles](../docs/img/bench_pq.png)

## What the comparison says

Verification of a signature of this repository's default set costs 24,179 gas. The cheapest lattice
verifier found, Falcon-512, costs 344,168: 14 times more. With the signature bytes at 16 gas each the
ratio is 10; with the bytes at the 64 gas floor of the Amsterdam rules it is 6.

This is a statement about the EVM as it is, without precompiles. Draft EIPs propose precompiles for Falcon
and ML-DSA. With a precompile verification costs a few thousand gas and the price of a transaction is its
bytes: a Falcon-512 signature is 666 bytes, an ML-DSA-44 signature 2,420, a signature of this account 572.
A one-time key without a tree can be shorter still (468 bytes above), at the price of more hashing.

Not measured, and why:

* Stork Wallet: announced as proprietary, no repository with contracts and no gas figures published.
* Project Eleven's Quantum Vault: the public repository holds a web application, no contracts.
* Qloak `pq-verifiers` (commit d93cab9): WOTS+ with 32-byte values under a tree of 4,096, a 2,528-byte
  signature. Its own snapshot gives 66,719 gas on average (59,923 to 77,512) with 10,000 optimizer runs;
  the same construction as Quanta and WOTS-39 above, so it was not built here.
* Aggregation, where one proof stands for many signatures, is a different design with a different unit
  of cost (gas per batch) and is not on this page.
