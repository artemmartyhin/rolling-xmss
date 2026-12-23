# Earlier designs

Not part of the account. These contracts are what the project went through on the way to it, kept because
the main README compares against them and their tests still run.

| File | What |
|---|---|
| `WOTSPlus.sol`, `XMSS.sol` | the starting point: WOTS+ with checksum chains and 32-byte hashes under a Merkle tree, written the obvious way |
| `FastXMSS.sol` | the same verifier in Yul |
| `PQAccount.sol` | an account on top of `XMSS.sol` with a bitmap of used leaves |
| `TreeAccount.sol` | the target-sum verifier of this repository under one tree of 2^h leaves, with a leaf counter on chain and an explicit rotation: the shape most other projects use |

`TreeAccount` lost to the rolling design on three counts: its signature carries a path of the whole tree
(700 bytes at height 10 against 572), the wallet has to derive every one-time key of the tree before the
first signature, and the tree runs out and needs a rotation transaction.

Their tests are in `test/earlier/`.
