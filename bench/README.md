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
falls inside the measured range.

Results on 2026-12-03, profile `l1` (ours re-measured after the loop was unrolled):

| Verifier | Kind | Signature | Verify | Verify + 16 gas per signature byte |
|---|---|---|---|---|
| this repository, tree of 1,024 | stateful | 692 B | 23,980 | 35,052 |
| RivaLabs FORS+C | one key per transaction | 2,448 B | 33,124 | 72,292 |
| QVault | stateful | 916 B | 46,759 | 61,415 |
| leanSphincs-s (SPHINCS-) | stateless | 4,164 B | 40,216 | 106,840 |
| leanSphincs-f (SPHINCS-) | stateless | 4,660 B | 45,352 | 119,912 |
| leanSphincs (SPHINCS-) | stateless | 5,684 B | 54,434 | 145,378 |
| Quanta | stateful | 2,656 B | 122,440 | 164,936 |

![Gas to verify one hash-based signature on the EVM](../docs/img/bench.png)

The chart is drawn by `tools/bench_chart.py` from the table above.

These schemes do different jobs: stateless signatures solve a harder problem than stateful ones.
With 10,000 optimizer runs RivaLabs' FORS+C verifies in 28,993 and this repository in 23,977.
