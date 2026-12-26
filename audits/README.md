# Static analysis

Automated reports for the contracts under `src/accounts`, `src/factory`, `src/libraries` and
`src/interfaces`. They are tool output, not an audit: nobody has reviewed this code independently.

**The reports were made on 3 December 2026 at commit `f26c626` and have not been repeated.** The code has
changed since. `RollingAccountFrames.sol`, `FrameClaims.sol` and the two contracts in `src/verifiers` did
not exist then and are not covered, and the line numbers in the reports are those of that commit. The Yul
account `frames/RollingAccountFramesOnly.yul` is outside what these tools read.

| Tool | Version | Report | Open findings |
|---|---|---|---|
| Slither | 0.11.6 | [slither.md](slither.md) | the report lists one detector (assembly, 10 places); the findings silenced in the source are in the triage below |
| Aderyn | 0.1.9 | [aderyn.md](aderyn.md) | 3 high (2 by design, 1 false positive), 2 low (1 false positive, 1 accepted) |
| `forge lint` | forge 1.8.1 | run locally | notes only |

Aderyn 0.1.9 is an old release. Newer ones could not be installed for this run (the crate is yanked
from crates.io and the latest GitHub releases carry no binaries), so its report should be repeated with
a current version.

To repeat them on the current code:

    slither . --filter-paths "lib/|test/|earlier/|bench/|script/" --checklist --show-ignored-findings > audits/slither.md
    aderyn . -i src/accounts,src/libraries,src/verifiers,src/interfaces,src/factory -o audits/aderyn.md
    forge lint src/accounts src/libraries src/verifiers src/interfaces src/factory

## Triage

### Fixed

| Finding | Tool | What was done |
|---|---|---|
| Shift of a literal in assembly (`shl(shift, 3)`) reported as an inverted shift | Slither, forge lint | The tweak type words are now precomputed constants; no literal is shifted any more |
| Floating pragma | Aderyn | The contracts are pinned to `0.8.28`. The interface `IRollingKeyAccount` keeps `^0.8.28` so that other projects can import it |
| `require` with string messages | forge lint | Custom errors everywhere |
| Narrowing cast could wrap in `TreeAccount.rotate` when the leaf space ends | forge lint | Explicit `LeafSpaceExhausted` check before the cast |
| Hot leaves could in principle reach the recovery range | review | No longer applies: recovery was a second tree then and is a FORS key now, which shares no leaves with the hot keys |
| Tests derived the recovery key from the hot secret seed, so the "cold" key was not cold | review | Separate secret seed for recovery in tests, a test that the hot secret cannot recover, requirement documented |
| Plain import | forge lint | Named import |
| Factory emitted its event after calling the new clone | Slither, forge lint | Event first, then the call |
| EntryPoint address not checked for zero | Slither, forge lint | `InvalidEntryPoint` check in the constructor |
| Ignored result of the prefund transfer flagged as a redundant statement | Slither | Explicit `pop(call(...))` with the reason next to it |
| Literal `32` for the root field of the signature | Aderyn | Named constant |

### Accepted, with reasons

| Finding | Tool | Why it stands |
|---|---|---|
| ETH is sent to an arbitrary destination; `execute` has no `msg.sender` check (Aderyn H-3) | Aderyn, Slither, forge lint | This is what an account does. Authorisation is the signature, which covers the callee, the value, the calldata, the chain, the account and the nonce. Anyone may relay |
| Low-level call | Slither, forge lint | Needed to call an arbitrary callee and return its result without reverting |
| Unprotected initializer, `RollingAccountClone.initialize` (Aderyn H-2) | Aderyn | It is protected by state, not by caller: it runs only on a clone whose root slot is still zero, only once, and the factory calls it in the transaction that creates the clone. The implementation itself refuses it |
| `abi.encodePacked` with dynamic types before `keccak256`, `RollingAccountFactory._predict` (Aderyn H-1) | Aderyn | False positive: the packed values are one byte, an address and two 32-byte words, all of fixed length. This is the CREATE2 address formula |
| `entryPoint()` could be external (Aderyn L-1) | Aderyn | False positive: the base contract calls it internally |
| External calls in a loop, revert inside a loop (`runBatch`) | Slither, forge lint | A batch is a list of calls the owner signed, and a failing call must undo all of them |
| No zero-address check on `to` | Slither, forge lint | The owner chooses the callee; a check would only restrict them |
| Event emitted after the external call | Slither, forge lint | The event reports whether the call succeeded. State is final before the call, so re-entry cannot reuse the signature |
| Events could index more fields (Aderyn L-2) | Aderyn | `nonce`/`leaf` and `to` are indexed; the rest is not worth a topic |
| Assembly usage | Slither, forge lint | The verifier is written in Yul on purpose: hashing in a loop of Solidity costs several times as much. Blocks are marked memory-safe |
| Casts that narrow a packed word | forge lint | Each is a field extraction from the packed state slot; the reasoning is next to each cast |
| `keccak256(abi.encode(...))` could be assembly | forge lint | A few hundred gas, not worth the loss of readability in the digest functions |

### What these tools cannot see

* Whether the parameter set gives the claimed security level. See "Known gaps" in the main README and docs/SECURITY.md.
* One-time use. The contracts reject a leaf they have already accepted, but a signer that signs two
  different messages with one leaf has leaked key material before any contract sees it.
* The Rust signer, the parameter generator and the test vectors.
