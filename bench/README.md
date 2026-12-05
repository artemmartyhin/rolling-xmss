# One stand for hash-based signature verifiers on the EVM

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
falls inside the measured range (38,516 to 54,641).

Results on 2026-12-05. This repository is measured in two parameter sets: its default `l1`, with the
128-bit hash values that QVault, RivaLabs and leanSphincs also use (Quanta uses 256-bit values), and `ef`,
with 208-bit values sized by the bounds of ePrint 2025/055. The last column is the least a transaction pays for the
signature bytes under the Amsterdam rules, 64 gas per byte of calldata, before any verification.

| Verifier | Kind | Signature | Verify | Verify + 16 gas per signature byte | Signature bytes at 64 gas |
|---|---|---|---|---|---|
| rolling-xmss `l1`, tree of 1,024 | stateful | 700 B | 24,179 | 35,379 | 44,800 |
| rolling-xmss `ef`, tree of 1,024 | stateful | 1,198 B | 26,498 | 45,666 | 76,672 |
| QVault | stateful | 916 B | 46,339 | 60,995 | 58,624 |
| RivaLabs FORS+C | one key per transaction | 2,448 B | 33,124 | 72,292 | 156,672 |
| leanSphincs-s (SPHINCS-) | stateless | 4,164 B | 40,216 | 106,840 | 266,496 |
| leanSphincs-f (SPHINCS-) | stateless | 4,660 B | 45,352 | 119,912 | 298,240 |
| leanSphincs (SPHINCS-) | stateless | 5,684 B | 54,434 | 145,378 | 363,776 |
| Quanta | stateful | 2,656 B | 122,440 | 164,936 | 169,984 |

Read the last column with care: with a tree of 1,024 keys QVault's signature is shorter than this
repository's in the `ef` set, because its hash values are 128 bits. At equal hash length (`l1`) it is
216 bytes longer. The account in this repository does not use a tree of 1,024: its trees have 4 leaves,
and its signatures are 990 bytes (`ef`) or 572 bytes (`l1`).

Both rows of this repository are the external-call figure of `test/External.t.sol`, the higher of its two
procedures. To measure the `ef` row, switch the parameter set as the main README describes and run the
stand again.

![Gas to verify one hash-based signature on the EVM](../docs/img/bench.png)

The chart is drawn by `tools/bench_chart.py` from the table above.

These schemes do different jobs: stateless signatures solve a harder problem than stateful ones.
With 10,000 optimizer runs RivaLabs' FORS+C verifies in 28,993 and this repository's `l1` set in 23,984.
