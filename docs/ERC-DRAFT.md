---
title: Accounts with rolling one-time keys
description: Interface and wallet rules for smart accounts whose signing key is used up by signing
status: Draft (not submitted)
type: Standards Track
category: ERC
requires: 4337 (optional)
---

## Abstract

Hash-based signatures are the post-quantum signatures that need nothing but a hash function, and the
short ones are one-time: a key that signs two different messages is broken. A smart account can hold
such a key if every transaction installs the next key. This document specifies what such an account
exposes, what it must bind into the signed message, and what a wallet must and must not do with the key.
It does not specify a signature scheme. An account names its scheme, and the same wallet rules apply to
a single Winternitz key per transaction, to a small Merkle tree of keys per transaction, and to schemes
not yet written.

## Motivation

Several accounts of this kind exist as prototypes. They verify different signatures, but they all had to
answer the same questions, and they answered them differently or not at all:

1. **Which key is in force?** A wallet that has lost its counter, or a second device, has to learn it
   from the chain.
2. **How does the next key get there?** If it is not inside the signed message, anyone who sees a
   signature can install a key of their own.
3. **What happens when a transaction is replaced?** A fee bump with different contents, or a user
   operation that a bundler rejected and the wallet corrected, is a different message. With one one-time
   key per transaction the wallet must either reuse the key, which breaks it, or wait for a transaction
   that may never land.
4. **What does `isValidSignature` mean?** Signing an off-chain message uses up a key, and the chain does
   not know. The next transaction then reuses it.
5. **What if the signer's state is lost or wrong?** Restoring a seed from paper says which keys exist,
   not which were used.
6. **What does a failed inner call do?** The signature is public by the time the call fails.

These are properties of one-time keys, not of a particular scheme. A wallet that supports one such
account today cannot drive another, and each new account rediscovers the same failures. The third one
appeared on the first live run of the reference implementation: the EntryPoint rejected the account's
first user operation for a gas limit that was too low, and the corrected operation was a different
message.

There is a cost argument for fixing this now. Where a transaction pays a floor price per calldata byte
(64 gas per byte under the rules live on Sepolia since 2026), the size of the signature decides the cost
of a post-quantum transaction, and one-time signatures are several times shorter than stateless ones.
They will be used. The state they need should be handled the same way everywhere.

## Specification

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT" and "MAY" are to be interpreted as described in
RFC 2119 and RFC 8174.

### Terms

* **Key**: a 32-byte commitment stored by the account, for example a Merkle root over one-time public
  keys or the hash of a single one-time public key.
* **Sequence number**: the number of actions the account has accepted, recoveries included.
* **Action**: anything the key authorises: a call, a batch of calls, a user operation.
* **Rolling**: replacing the key in force by the key committed to in the action just accepted.

### Interface

```solidity
interface IRollingKeyAccount {
    event Recovered(uint64 indexed sequence, bytes32 newKey);

    function keyState() external view returns (bytes32 key, uint64 sequence);
    function keyScheme() external view returns (bytes32 schemeId);
    function signaturesPerKey() external view returns (uint256 count);

    function recoveryKey() external view returns (bytes32 key);
    function recoveryScheme() external view returns (bytes32 schemeId);
    function recoveryBudget() external view returns (uint256 count);
    function recoverDigest(bytes32 newKey) external view returns (bytes32);
    function recover(bytes32 newKey, bytes calldata signature) external;
}
```

`keyScheme` and `recoveryScheme` return the keccak256 hash of a published name that fixes the scheme and
every parameter a signer needs, for example `TS-XMSS-keccak256/N16/S16/R24/C32/T314/L20`. Parameters that
differ per account, such as a public seed, are exposed by functions the scheme defines.

`signaturesPerKey` is the number of different messages the key in force can sign for one sequence number:
1 for a single one-time key, `2^h` for a tree of height `h`.

### Rules for the account

1. **The next key is signed.** The message verified for every action MUST contain the key that will be
   in force after it. The account MUST NOT accept a next key from outside the signed message.
2. **The message is bound.** The message MUST also contain the chain id, the account's address, the
   current sequence number and a tag that differs between kinds of action. A signature for one kind of
   action MUST NOT verify as another kind.
3. **Accepting is rolling.** When a signature verifies, the account MUST, before any external call,
   store the next key and increase the sequence number by one.
4. **A failed call still rolls.** If the authorised call or batch fails, the account MUST keep the new
   key and sequence number. It MAY report the failure. It MUST NOT revert the whole transaction for that
   reason alone, because the signature has been published and would stay valid.

   **But the call must have had its gas.** Where somebody other than the owner chooses the gas of the
   transaction, as with a direct call that anyone may relay, the signed message MUST contain the gas the
   account must still have when it makes the call, and the account MUST revert the whole transaction,
   key and sequence number unchanged, when it has less. Otherwise the relayer can give enough gas for
   the signature check and too little for the call, which then fails and, by this rule, spends the key.
   A revert here leaves the signature usable for the same message only, which is what the owner signed.
   Paths where the gas of the call is already under the signature, such as an ERC-4337 user operation,
   need nothing more.
5. **No off-chain signatures by the rolling key.** The account MUST NOT accept the rolling key for
   ERC-1271 `isValidSignature`, for permits, or for any check that does not roll the key. If it
   implements ERC-1271 at all, it MUST use a different key whose scheme is not one-time.
6. **One-time keys are bound to their position.** If the key commits to several one-time keys, the
   scheme MUST bind each one-time key to the sequence number, so that a key of one sequence number
   cannot be presented for another.
### Rules for recovery

7. The account MUST have a recovery key, fixed at creation or replaceable only by itself, whose scheme
   needs no signer state: a signature is determined by the secret and the message. A few-time scheme
   such as FORS qualifies. A one-time scheme does not.
8. `recover(newKey, signature)` MUST verify `signature` over `recoverDigest(newKey)`, which is bound as
   in rule 2, then store `newKey`, increase the sequence number by one and emit `Recovered`. It MUST be
   callable by anyone.
9. `recoveryBudget` MUST return the number of recoveries after which the recovery scheme falls below
    its stated security level. Wallets SHOULD warn before that number is reached.
10. The recovery secret SHOULD NOT be derivable from the secret of the rolling key. The account cannot
    check this. Wallets MUST NOT derive both from one seed without telling the user that recovery then
    protects against lost state only, not against a stolen signer.

### Rules for the wallet

11. **Write before release.** The wallet MUST record that a one-time key is used, in durable storage,
    before the signature leaves the signer.
12. **Same message, same signature.** For a message it has already signed for the current sequence
    number, the wallet MUST return the stored signature and MUST NOT sign again, including with a
    different randomizer.
13. **Different message, different one-time key.** For each new message under one sequence number the
    wallet MUST use a one-time key that has not signed. When `signaturesPerKey` are used and nothing has
    landed, the wallet MUST stop and offer recovery.
14. **The chain is the counter.** Before signing, the wallet MUST read `keyState` and sign for that
    sequence number. If the chain is ahead of the wallet's record, the wallet moves to the chain's number
    and SHOULD check that the key in force is one it can derive; if it is not, somebody else recovered
    the account and the wallet MUST NOT sign. If the chain is behind a number the wallet has already
    signed for, the wallet MUST refuse: it is looking at another chain or another account.
15. **Restored wallets assume the worst.** A wallet rebuilt from seeds MUST treat every one-time key of
    the current sequence number as used, and MUST obtain a new key by recovery before signing.
16. **One signer per one-time key.** A wallet MUST NOT sign from two copies of the same state. A wallet
    that supports several devices MUST give each device its own one-time keys of every sequence number,
    so that no two devices can choose the same one.

### ERC-4337

An account that is also an ERC-4337 account:

* MUST take the next key from the `signature` field of the user operation, as its first 32 bytes, and
  MUST verify the rest of the field over a digest of `userOpHash` and that next key;
* satisfies rule 2 through `userOpHash`, which carries the chain id, the EntryPoint and the account, and
  through rule 6, which ties the one-time key to the sequence number;
* MUST roll in `validateUserOp`. Rule 4 then holds by construction: the EntryPoint does not revert
  validation when execution fails;
* MUST return `SIG_VALIDATION_FAILED` and MUST NOT roll when the signature does not verify;
* SHOULD use nonce key 0 only. Parallel nonce keys of the EntryPoint do not give parallel one-time keys.

During validation the account reads and writes one storage slot of its own, which ERC-7562 allows.

## Rationale

**Why the key is opaque.** One 32-byte commitment covers a hash of a one-time public key, a Merkle root,
and a root of a hypertree. The wallet rules do not depend on which.

**Why a count of signatures per key and not just one.** A single one-time key per transaction makes
every replaced transaction a choice between key reuse and a stuck account. A small tree of keys per
transaction costs one or two extra hash values in the signature and removes that choice. The interface
lets an account say 1 and lets the wallet act accordingly.

**Why no event for an ordinary roll.** `keyState` already tells a wallet everything, and an event costs
gas on every transaction. Recovery is rare and worth watching for, so it has one.

**Why recovery must be stateless.** The recovery key exists for the moment when the signer's state
cannot be trusted. A recovery key that itself needs a counter fails in the same moment. A stateless
signature is long, and that is acceptable for an operation that should almost never happen.

**Why a failed call still rolls.** If the account reverted, the published signature would remain valid
for the same sequence number, and anyone could replay it later under conditions where the call succeeds.

**Why not ERC-1271.** An application that asks for a signature expects to be able to ask again. A
one-time key cannot give that. Applications can use on-chain approvals instead, which roll the key like
any other action.

**What this does not cover.** Accounts with one long-lived Merkle tree and a leaf counter are stateful
too, and rules 5 and 11 to 16 apply to them unchanged with the leaf index in place of the sequence
number. Their key does not roll, so rules 1 and 3 do not apply. Stateless schemes need none of this.

## Backwards Compatibility

The interface adds functions and does not change any existing standard. An ERC-4337 account that follows
it remains an ERC-4337 account. Applications that rely on ERC-1271 will not work with the rolling key;
that is intended.

## Reference Implementation

`src/accounts/RollingAccount.sol` in this repository, with `RollingAccount4337.sol` for ERC-4337 and
`RollingAccountClone.sol` for cheap per-user instances. The key is the root of a Merkle tree of four
target-sum Winternitz keys, the recovery key is FORS, both over keccak256. The wallet rules are
implemented by the `wallet-*` commands of the signer in `signer/`, including the split of a tree's leaves
between two devices. Rules 1 to 4 and 8 are checked symbolically for every answer a verifier could give
(`docs/FORMAL.md`). A live instance is described in
`docs/TESTNET.md`.

Measured cost of following these rules, whole transactions with an empty inner call:

| | Old gas rules | Rules live on Sepolia |
|---|---|---|
| direct call, 572-byte signature | 67,379 | 69,879 |
| user operation through EntryPoint v0.7 | 113,299 | 135,899 |
| the same from a minimal ECDSA account | 78,857 | 93,357 |
| recovery, 3,352-byte stateless signature | 156,340 | 236,440 |

## Security Considerations

**Key reuse cannot be prevented on chain.** If a signer breaks rules 11 to 16, two signatures by one
one-time key exist and the account cannot know. For the reference scheme this was measured: two or four
signatures by one key did not yield a forgery in about a thousand attempts each, eight did in
1 to 3% of attempts and sixteen in a quarter to a third, depending on the parameter set. Reuse is never safe; these figures only say how fast it fails.

**Front-running.** Anyone can submit a signed action or a signed recovery. That is harmless because the
message fixes what happens, the gas the call is given included (rule 4). A wallet MUST NOT sign two
actions for one sequence number unless it accepts that either may land.

**Gas chosen by the relayer.** A call receives at most 63/64 of the gas its caller has left. An account
that rolls its key before the call and keeps the roll when the call fails hands whoever relays a way to
burn a signed action. In the reference implementation without a floor it works on calls that need about
200,000 gas or more; below that the account itself runs out after the call and the transaction reverts.
The attacker pays the gas and gains nothing but the owner's lost action, and in a call that swallows
the failure of an inner call it can do more than that. The second part of rule 4 closes it. Reported
for the reference implementation by Zealynx in December 2026.

**Recovery is a second way in.** Whoever holds the recovery secret controls the account. It deserves
more protection than the everyday key, not less, and rule 10 exists because the natural implementation,
one seed for everything, defeats the purpose.

**Griefing through recovery.** A recovery invalidates pending actions. Only the holder of the recovery
key can do that.

**Lifetime.** Security bounds of hash-based schemes count the one-time keys made under one public
parameter. An account that never stops rolling has to move to fresh public parameters at a bounded
interval. The reference implementation derives a new seed every 2^20 one-time keys.

**Scheme identifiers are claims.** `keyScheme` tells a wallet how to sign. It does not prove that the
account verifies that scheme. Wallets SHOULD only drive account code they recognise.

**This document has not been reviewed.** Neither the rules nor the reference implementation have been
audited, and the security analysis of the reference scheme is the author's reading of the source papers.

## Copyright

Copyright and related rights waived via CC0.
