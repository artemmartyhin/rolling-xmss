# Security analysis

What this document is: a comparison of the scheme in this repository with the papers it is built from,
done by the author of the code, with the sources read in full. What it is not: a proof, or a review by a
cryptographer. Every place where the scheme leaves the ground the papers cover is listed in
"Deviations", and those are the places a reviewer should look at first.

Sources:

* [DKKW25] Drake, Khovratovich, Kudinov, Wagner, *Hash-Based Multi-Signatures for Post-Quantum
  Ethereum*, ePrint 2025/055. The construction and the bound used here.
* [DKKW25b] the same authors, *Technical Note: LeanSig for Post-Quantum Ethereum*, ePrint 2025/1332. How
  they choose target sums.
* [HK22] Hülsing, Kudinov, *Recovering the tight security proof of SPHINCS+*, ePrint 2022/346.
* [HKRY23] Hülsing, Kudinov, Ronen, Yogev, *SPHINCS+C*, ePrint 2022/778. Where dropping the checksum
  in favour of a constrained digest comes from.

## 1. The scheme is Construction 3 of [DKKW25] with the target-sum encoding

| [DKKW25] | Here |
|---|---|
| Tweakable hash `Th(P, T, M)`, Section 7.2: `Truncate_n(SHA-3(P ‖ T ‖ M))` | `H_N(pubSeed ‖ tweak fields ‖ M)` with keccak256, `P = pubSeed`. One 32-byte word holds `P` and the tweak |
| Chain tweak `tweak(ep, i, k)`, injective, disjoint from the tree tweaks (Construction 2) | type 0, `leaf`, chain index, step. The step is the position of the input (0..14) where the paper uses the position of the output (1..15): the same set of calls, numbered differently |
| Merkle tree, Construction 1: leaf `Th(P, tweak_mt(0, i), pk_ep)`, node `Th(P, tweak_mt(l, i), (left, right))` | type 1 with `leaf` for the leaf hash, type 2 with height and index for nodes. Distinct type bytes keep the three families disjoint |
| Message hash `Th_msg(P, tweak_m(ep), (m, ρ))` truncated to `v·w` bits, Construction 6 | type 3 with `leaf`: `keccak256(tweak ‖ ρ ‖ m)`, the top `4·CHAINS` bits |
| Code `C = {x : Σ x_i = T}`; `Ver` returns 0 if `x ∉ C` | the verifier rejects unless the digits sum to `TARGET` |
| `Sig`: sample `ρ` up to `K` times until `IncEnc ≠ ⊥` | the signer tries up to `MAX_TRIES` randomizers |
| One signature per epoch (synchronized signatures, Definition 8) | an epoch is a leaf; the wallet signs at most one message per leaf and the account accepts a leaf at most once |

Incomparability of the code is Lemma 7 of [DKKW25]: two different digit strings with the same sum cannot
dominate each other. `test/unit/TSXMSS.t.sol` checks the two failure cases on real signatures: a
randomizer with the wrong sum, and a different randomizer that also hits the sum.

The notion proved is *strong* unforgeability (Remark 2): a second, different signature on an already
signed message also counts as a forgery. The wallet relies on the same property from its side: asking
twice for one message returns the stored signature, never a new one.

## 2. The bound

Theorem 1 and Corollary 2 of [DKKW25], for an adversary making `q_s` signing queries:

    Adv ≤ SM-TCR(Th; 2·L·v·2^w)            a collision in the tree or in a chain
        + SM-rTCR(Th_msg; q_s, K)          a second (message, randomizer) with the same codeword
        + 2 · SM-TCR(Th; L·v·2^w)
        + L·v·2^w · ( 2^w · SM-UD(Th; 1) + SM-PRE(Th; 1) )      a chain step inverted

`L` is the number of one-time keys under one public parameter, `v` the number of chains, `2^w` the base.

`tools/security_bounds.py` plugs a parameter set into the heuristic bounds of Table 1 of the paper (hash
modelled as a classical or quantum random oracle) and reports each term as the `k` with
advantage / time ≤ `2^-k`, the way Section 6 of the paper derives its requirements. Lifetime `2^20`:

| Parameter set | Hash | Randomizer | Message hash | Paper bound, classical / quantum | Without the guessing factor |
|---|---|---|---|---|---|
| `l1` | 128 bits | 192 bits | 128 bits | 92.7 / 25.1 | 122.1 / 58.1 |
| `s160` | 160 bits | 224 bits | 160 bits | 124.4 / 40.8 | 154.1 / 74.1 |
| `ef` | 208 bits | 192 bits | 140 bits | 137.7 / 65.0 | 137.7 / 65.1 |

The paper's target is 128 / 64. `ef` meets it by construction; that the script reproduces this is a check
of the script.

### What the two columns mean

The last line of the bound carries the factor `L·v·2^w`, and undetectability another `2^w`. In the proof
this is Game 5, "a standard guessing argument": the reduction guesses the epoch, the chain and the
position it will be challenged on, because the hash properties it reduces to are *single-target*
preimage resistance and undetectability. Nothing in the paper suggests an attack that gains this factor.

[HK22] proves the same kind of statement for WOTS-TW (Theorem 1 there) without that factor, by assuming
the *multi-target* versions of the same properties for distinct tweaks:

    InSec(WOTS-TW) ≤ InSec_prf + InSec_sm-tcr(l·w) + InSec_sm-pre(l) + w · InSec_sm-ud(l)

For a hash with a different tweak in every call, the generic cost of breaking any one of many targets
is the cost of breaking one, classically and with Grover. That is the argument behind SLH-DSA using
128-bit values at level 1, and it is what the `l1` set relies on. [HK22] is explicit about how far
this is proved: tight for a single target, and for many targets "a non-tight unconditional bound and a
tight bound based on a previous conjecture".

So the parameter sets differ in an assumption, not in a known attack:

* `ef`: security follows from single-target properties of the hash, with all proof losses paid for.
* `l1`: security at 122 / 58 bits needs multi-target preimage resistance and undetectability for distinct
  tweaks to cost as much as the single-target versions. Under the weaker assumption the same parameters
  only give 93 / 25 bits.
* `s160`: the argument of `l1` with every size at 160 bits, the level
  [proposed for all of Ethereum](https://ethereum-magicians.org/t/30775): 154 / 74 bits under the multi-target
  assumption, 124 / 41 under the weaker one. Its recovery key has 20 trees.

The remaining distance of `l1` from 128 / 64 in the right-hand column is bookkeeping: 128-bit values give
at most `128 - 1` and `64 - log 12`, and the union over five terms costs `log 5`.

### The randomizer

Equation (14) of [DKKW25] asks for `log|R| ≥ max{k_C + log 5 + log q_s + log K + 1,
2(k_Q + log 5 + log 3 + log K) + log q_s}`. The number of tries `K` is in it because the signer shows the
world up to `K` candidates per signature.

An earlier version of this repository used a 128-bit randomizer in `l1`, on the grounds that SLH-DSA
does. That precedent does not apply: SLH-DSA does not search over its randomizer. With `q_s = 2^20` and
`K = 2^18` the bound gave about 90 classical and 35 quantum bits for that term. All parameter sets now size the
randomizer by equation (14), which costs 8 more bytes of signature. `K` is the cap the signer enforces
(`MAX_TRIES`), 64 times the expected number of tries.

### The target sum

In the bound the target sum `T` appears only through `K`: Lemma 8 reduces to SM-rTCR with the predicate
"the output is in the code", and the Table 1 bound for SM-rTCR depends on `|H|`, `|R|`, `q_s` and `K`,
not on the size of the code. [DKKW25b] chooses its target sums the same way this repository does: "chosen
maximally (i.e., minimal verification hashing)" subject to a limit on the signer's expected tries.
`--tries` trades signer work for verifier steps and lengthens the randomizer accordingly.

## 3. Deviations from what the papers cover

These are the points where the claims above are an argument of mine rather than a citation.

1. **Many trees under one public seed.** Construction 3 has one Merkle root for the whole lifetime. The
   rolling account has a new small tree per transaction, and the root of tree `n + 1` is part of the
   message signed by tree `n`. All trees are subtrees of one virtual tree with global leaf and node
   indices, so every hash call in the lifetime has its own tweak and the multi-target counts of the bound
   apply with `L` equal to all leaves ever used under that seed. That is why the lifetime is a property
   of the seed, and why the account moves to a new seed after `2^LOG_LIFETIME` leaves (deviation 7). What is not written down anywhere is the composition step:
   that accepting a root because the previous tree signed it loses nothing beyond the sum of the two
   forgery probabilities. It is the hypertree argument of XMSS^MT and SPHINCS+, applied by analogy.
2. **The randomizer is derived, not sampled.** The paper samples each candidate uniformly. The signer
   computes one PRF output from the secret seed, the leaf and the message, and tries `base`, `base + 1`,
   and so on. A PRF in place of fresh randomness is the standard move (Remark 7 of [DKKW25] makes it for
   the keys), but consecutive candidates are not independent samples, which the SM-rTCR game assumes.
   The verifier does not care how the randomizer was found, so a signer that wants to stay inside the
   model can spend a second hash per try on an independent candidate.
3. **A FORS recovery key under the same public seed.** It uses tweak types 4 to 7, disjoint from the
   types of the one-time scheme. Its secret seed must be a different one; the contract cannot check that.
   See section 4.
4. **keccak256 instead of SHA-3-256**, and a different order of the hash inputs. The paper's statements
   are about the abstract tweakable hash.
5. **The signed message is a keccak256 digest of the call.** Remark 1 of [DKKW25] allows compressing
   long messages with a collision-resistant hash; that puts a 256-bit collision search on the list of
   things an attacker who chooses messages can try.
6. **The account.** Replay, domain separation between `execute`, batches, recovery and user operations,
   and the rule that a failed call still consumes the key are outside every paper cited here. That last
   rule needs a companion: a direct call can be relayed by anyone, the relayer chooses the gas, and a
   call that runs out of gas is a failed call. So the owner signs a gas floor with every direct call, in
   the low 32 bits of the word that carries the next root, and the account reverts as a whole when it
   has less than that when it makes the call. Without it a relayer could spend a key on a call that
   never had a chance (reported by Zealynx, December 2026; `test_relayer_cannot_starve_the_call`).

7. **Later seeds are derived.** After `2^LOG_LIFETIME` leaves the account uses
   `keccak256(pubSeed | epoch)` as its public seed. The paper's parameter `P` is sampled at random and
   handed to the adversary only after the first stage of the SM-TCR game; a derived seed is known in
   advance. Targets in those games are hashes of secret values, so knowing the seed early gives nothing
   to precompute against, but this is an argument, not a citation. The secret seed is re-derived per
   epoch as well, because leaf indices repeat across epochs.

## 4. The recovery key

The one-time scheme needs the signer to know which keys it has used. The recovery key exists for the
moment that knowledge is gone, so it is a different scheme: FORS as specified for SLH-DSA (FIPS 205),
with `K = 16` trees of `2^12` leaves and the same tweakable hash. It is analysed in [HK22] together with
the rest of SPHINCS+, under the same multi-target assumptions the `l1` set relies on; [DKKW25] does
not cover it, so there is no single-target bound to put next to it and the `ef` sets only make its
hash values longer.

A forgery needs a message whose `K` indices all fall on leaves revealed by earlier signatures. After `q`
different messages, with every hash modelled as random:

    (1 - (1 - 2^-12)^q)^16 per try:   2^-128 at q = 16,   2^-112 at q = 32,   2^-96 at q = 64

(`s160` takes `K = 20` trees: `2^-160` at `q = 16`, `2^-140` at `q = 32`)

and half of that exponent against Grover. So it is a few-time key with a known budget, not a stateless
key in the sense of SLH-DSA with its hypertree. It differs from the standard in three ways: it stands
alone instead of being signed by a hypertree, the message digest is the keccak256 call of `SPEC.md`
rather than `H_msg` with its tree and leaf indices, and the randomizer is a deterministic PRF of the
secret seed and the message with no optional randomness. Every recovery message contains the account's
nonce, so the number of different messages equals the number of recoveries plus the abandoned attempts.

`few_signatures_do_not_cover_a_new_message` in `signer/src/fors.rs` checks the mechanism at the budget:
after 16 signatures, the best of 200,000 forger tries covers fewer than a quarter of the trees.

## 5. What reuse of a leaf costs

A leaf that signs two different messages is outside every security statement above. How fast it fails
was measured rather than assumed (`cargo test --release -- --nocapture reuse_erosion`, parameter set `l1`): of
about a thousand random codewords with the target sum, none could be opened from 2 or 4 signatures by
one leaf, 3% from 8, and a third from 16. `reusing_a_leaf_lets_anyone_forge` then builds a real forgery
of a chosen message from 16 signatures in about 64,000 hashes. So reuse does not break the scheme at
once, the way a missing checksum would, but each extra signature moves it there; an attacker willing
to grind can already exploit fractions far below one in a thousand. The rule stays: never twice.

### The same seeds on two chains

Nothing in the scheme knows the chain. The tweak of every hash starts with the public seed, and the keys
of tree `n` come from the seeds and `n` alone. The signed message contains the chain id, so the messages
for one transaction number differ between two chains, and a leaf that signs on both has signed two
messages. The account's address is in the message as well, so the same holds for two accounts on one
chain. The factory makes the first case easy to reach: the address depends on the first root, so the same
address on two chains is the same first key. A record kept per chain does not help. Two wallet files made
from the same seeds, one per chain, each look correct and reuse every leaf.

So the wallets keep chains and accounts apart in the derivation, which is rule 17 of the ERC draft. A
wallet is made for one chain and keeps one secret seed. From it:

    chain secret    = keccak256(seed | "ts-chain" | chain id as a 32-byte word)
    public seed     = keccak256(chain secret | "ts-pub-seed"), the first SEED_LEN bytes
    account secret  = keccak256(chain secret | "ts-account" | address)

The first tree comes from the chain secret and every later tree from the account secret. A recovery wallet
signs with the chain secret of its own seed. The first tree, the public seed and the recovery key cannot
depend on the address, because the factory computes the address from them. A hot wallet is told the
address once, before it signs anything. It records it next to the chain id, under its integrity code, and
refuses any other. The same seed on another chain has another public seed, other keys and another address,
and nothing signed on one chain reveals a secret of the other. The command line signer and the wallet of
the page derive the same values, and the tests of the page compare them.

What this leaves:

* Two accounts on one chain made from the same seed share the first tree, which is four one-time keys. A
  wallet file signs for one account only. A second file made from the same seed for a second account on
  the same chain would sign with those four keys as well, so: one seed, one account per chain.
* A wallet file written before this derivation existed has keys that come from its two seeds alone. It
  keeps working, `wallet-info` shows it as `chain none`, and for it the earlier rule stands: **one pair of
  seeds, one account on one chain.**
* Recovery replaces the key on the chain it runs on and nowhere else, and a stolen seed is stolen for
  every chain it is used on. The recovery key is now a different key on each chain, with a budget of its
  own there.
* An address made on one chain can be created on another by anyone, with the first key of its original
  chain. The wallet has no keys for that account there. The ERC draft describes how its owner takes it
  over through the recovery key, to keys made for that chain and that address; the wallets here do not
  have that flow yet.

Reported by `douglasborthwick-cry` in the discussion of ERC-8593, December 2026.

## 6. What was checked mechanically

* `tools/ref_verify.py`: a second verifier written from `SPEC.md` alone, with its own Keccak-256, agrees
  with the Rust reference on every vector, valid and invalid, and on 2,000 random signatures of which
  two thirds were damaged in one of seven ways (`ref_verify.py fuzz`), under every parameter set.
* The Solidity verifier agrees with the Rust reference on 150 cases of the same generator.
* The FORS verifiers in Solidity and Python agree with the Rust reference on its vectors; the Solidity one
  rejects every single-bit flip of a valid signature.
* The Solidity verifier agrees with the Rust reference on the same vectors, rejects every single-bit
  flip of a valid signature, and rejects random input under fuzzing.
* The straight-line Yul verifier is exercised under all three parameter sets.
* The wallet's rules (one message per leaf, state on disk before a signature leaves, the stored
  randomizer on re-sign) have unit tests.
* Static analysis of the contracts: `audits/`.

## 7. What was not checked

* The composition argument of deviation 1 and the effect of deviation 2 on the SM-rTCR bound.
* Side channels and fault attacks on the signer. The wallet seals its secret seed under a password only
  if one is given; without one the seed is in the file in the clear. Nothing is wiped from memory.
* Whether the Table 1 heuristics, proved for random oracles, hold for truncated keccak256 with these
  input layouts. The paper itself calls them heuristics.
* Anything by a person other than the author.
