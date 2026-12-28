# What is proved about the account, and what is not

`test/formal/RollingAccount.formal.t.sol` holds 13 properties of `RollingAccount` and `RollingAccount4337`.
[halmos](https://github.com/a16z/halmos) explores each of them symbolically: not for sampled inputs, as a
fuzzer does, but for every value of the arguments at once, by handing the path conditions to an SMT solver.

    python tools/formal.py            # the 13 properties, about half a minute
    python tools/formal.py mutants    # break the account 20 ways; every break must be caught

## The method

The account's logic and the signature verifiers are separate questions.

* **The verifiers** are 200 hash calls in Yul. A symbolic tool cannot say anything useful about them:
  whether a forged signature exists is a question about keccak256, not about the code. They are covered by
  vectors, by fuzzing, and by agreement of three independent implementations (`docs/SECURITY.md`, section 6).
* **The account** decides what a verified signature is allowed to do. That is ordinary logic, and it is
  where an account contract usually goes wrong: a missing binding, a state change in the wrong order, a
  path that skips the check.

So the `formal` build profile compiles the account from the same source files as the production build and
replaces only the two verifier libraries by oracles (`test/formal/stubs`). An oracle answers whatever the
test stored for it, whatever it is asked, and records what it was asked. The properties are then proved for
**every possible answer of the verifier**: every stored key, every transaction number below 2^64 - 1, every
accept or reject, every one-time-key index the verifier could report, every callee value and next key.

The production bytecode is not touched by this: the verifiers are imported by project path so that a
remapping can swap them, and gas is the same to the unit.

## The properties

| Property | In words |
|---|---|
| `check_execute_rolls_iff_accepted` | A direct call goes through only when the verifier accepts a one-time key of the current tree. Then the signed next key is in force and the transaction number is one higher. Otherwise the call reverts and nothing changed. An accepted call is refused for one reason only, its signed gas floor, and with no floor it always goes through. |
| `check_execute_verifies_this_call` | What the verifier is asked is the stored key, the tree height, the account's seed and a message that binds the chain, the account, the current number, and exactly this callee, value, data and the word with the next key and the gas floor. The expected message is built by the test, not taken from the account. |
| `check_callee_sees_the_rolled_key` | The callee already sees the new key and number. All state is final before the external call, so re-entering the account cannot use the old key. |
| `check_failed_call_still_rolls` | A failing inner call does not undo the roll. |
| `check_batch_rolls_iff_accepted` | The same acceptance rule for a batch, over the digest of the batch, with the same gas floor. |
| `check_failed_batch_moves_nothing_but_the_key` | A batch with a failing call moves no ETH, and the key still rolls. |
| `check_recover_rolls_iff_accepted` | Recovery goes through exactly when the recovery verifier accepts, whoever calls and whatever the everyday verifier would say. It is asked about the account's seed, its recovery key and the digest of the new key under the current number. |
| `check_validate_rolls_iff_accepted` | For the EntryPoint, validation returns 0 and rolls exactly when the verifier accepts a key of the current tree over the digest of the user operation hash and the next key. Otherwise it returns 1, changes nothing and does not revert. |
| `check_validate_rejects_a_short_signature_field` | A signature field too short to hold a next key fails validation. |
| `check_only_the_entry_point` | No caller other than the EntryPoint can validate or execute through the ERC-4337 path, even with a signature the verifier accepts. |
| `check_run_batch_only_self` | The second half of a batch can be entered only by the account itself. |
| `check_receiving_eth_does_not_touch_the_key` | A plain transfer changes nothing but the balance. |
| `check_digests_of_different_actions_differ` | The digests of a call, a recovery and a user operation are different for all arguments, so a signature for one kind of action is never a signature for another. This one assumes that keccak256 has no collisions between inputs of different length, as the tool does. |

Together they say: **the key and the transaction number change only through a verified signature of the
current key or of the recovery key, each signature is good for exactly one transaction number, and what
is executed is what was signed.**

These functions are every way to change the account's state. `tools/check_entry_points.py` reads the
compiled ABI and fails if the account has a state-changing function that is not on the list, so a new
entry point cannot appear without a decision about how it is checked. CI runs it.

## Are the properties strong enough to notice a bug?

A proof that passes says little if the property is weak. `python tools/formal.py mutants` changes one line of
the account at a time, 20 times, and requires at least one property to fail each time:

| The account is changed so that... | Caught by |
|---|---|
| a one-time key of another tree is accepted | `execute`, `batch` and `validate` acceptance rules |
| the transaction number does not grow | six properties |
| the next key is not installed | six properties |
| a rejected signature still executes | `execute` and `batch` acceptance rules |
| recovery needs no valid signature | `check_recover_rolls_iff_accepted` |
| a recovery signature can be replayed | `check_recover_rolls_iff_accepted` |
| a call is refused for bits of the next key instead of its gas floor | `check_execute_rolls_iff_accepted`, `check_execute_verifies_this_call` |
| a batch is refused for bits of the next key instead of its gas floor | `check_batch_rolls_iff_accepted` |
| the next key is not covered by the signature | `check_execute_verifies_this_call` |
| the transaction number is not covered by the signature | `check_execute_verifies_this_call` |
| the chain is not covered by the signature | `check_execute_verifies_this_call` |
| the transaction number is not covered by a recovery signature | `check_recover_rolls_iff_accepted` |
| the calls of a batch are not covered by the signature | `check_batch_rolls_iff_accepted` |
| anyone can run the second half of a batch | `check_run_batch_only_self` |
| a batch is no longer all or nothing | `check_failed_batch_moves_nothing_but_the_key` |
| validation succeeds on a rejected signature | `check_validate_rolls_iff_accepted` |
| validation succeeds on a rejected signature, after paying the prefund | `check_validate_rolls_iff_accepted` |
| a rejected signature keeps the prefund, so that a bundler cannot estimate a new account | `check_validate_rolls_iff_accepted`, `check_validate_rejects_a_short_signature_field` |
| anyone can act as the EntryPoint | `check_only_the_entry_point` |
| the next key of a user operation is not covered by the signature | `check_validate_rolls_iff_accepted` |

20 of 20 are caught. The first version of the properties caught 11 of 13: the two that survived removed the
next key and the transaction number from the signed message, and the property compared the message with
the account's own digest function, that is, with itself. The properties now build the expected message
independently. That is the reason this run exists.

## Limits

* **The verifiers are assumed, not proved.** Everything above holds for any verifier. That a forged
  signature is not accepted is a separate claim with separate evidence.
* **Bounded inputs.** Fixed-size arguments are fully symbolic. For `bytes` arguments (call data, the
  signature) the tool explores lengths 0, 65 and 1,024 with symbolic contents, not every length. The
  account does not branch on those lengths, except for the 32-byte minimum of a user operation's signature
  field, which has its own property.
* **Gas is not modelled.** The tool treats the gas left as an unknown, so the properties say when a gas
  floor may refuse a call and that a refusal changes nothing, not how much gas a call receives. That a
  relayer cannot starve a call is a unit test, `test_relayer_cannot_starve_the_call`.
* **One tree height.** The model account has 4-leaf trees, the height the factory and all deployments use.
* **The first epoch** in `check_execute_verifies_this_call`: the seed handed to the verifier is checked
  for transaction numbers below 2^18. Later epochs derive their seed by a hash, covered by unit tests.
* **The clone.** `RollingAccountClone` reads its parameters from its own code and has an `initialize`
  function. Both are covered by unit tests, not by these properties.
* **The tool.** halmos is a symbolic executor for EVM bytecode, not a proof assistant. Its result is as
  good as its model of the EVM and the SMT solver behind it. In this profile forge's incremental build was
  seen to leave dependent contracts stale after a source change, which made a broken account pass. The
  runner therefore always builds from scratch, and the mutant run exists to catch that kind of silence.
