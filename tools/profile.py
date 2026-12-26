"""Generate the TS-XMSS parameter set for both sides: src/libraries/TSParams.sol and signer/src/ts_params.rs.

    python tools/profile.py l1        the default: 16-byte hash values and seed, as in SLH-DSA-128 (NIST level 1)
    python tools/profile.py s160      the same argument one level up: every size scaled from 128 to 160 bits
    python tools/profile.py ef        the conservative option: every size from the bounds of ePrint 2025/055, Section 6
    python tools/profile.py ef 12     the same for a lifetime of 2^12 one-time keys instead of 2^20
    python tools/profile.py l1 --tries 16     let the signer grind longer: 2^16 expected tries instead of 2^12

l1 and ef target 128 bits classical / 64 bits quantum and differ in which security argument sizes the hash:

  l1  relies on multi-target properties of the tweakable hash, where distinct tweaks make every target
      separate (the tight SPHINCS+ argument of ePrint 2022/346). 128-bit values are then enough.
  ef  follows ePrint 2025/055, whose proof uses single-target preimage resistance and undetectability and
      pays for guessing the epoch, the chain and the position: log(lifetime * chains * 2^(2w)) extra bits.

s160 is l1 with 160 in the place of 128: 20-byte hash values and seed, a 160-bit message hash (40 chains),
the randomizer of Requirement 2 for 160 / 80 bits, and a recovery key of 20 trees instead of 16. It is the
level proposed as Ethereum's long-term one, under the same multi-target argument as l1.

The lifetime is the number of one-time keys ever made under one public seed (default 2^20). The account
enforces it. The randomizer length follows Parameter Requirement 2 of 2025/055 in every profile, l1
included: SLH-DSA does not grind its randomizer, so its 128-bit randomizer is no precedent for a scheme
that does. K in that requirement is the cap on the signer's tries, set to 64 times the expected number
(the signer then fails with probability below 2^-90).

The target sum is the largest one the signer hits within 2^tries expected tries (exact count; default
12). ePrint 2025/1332 chooses its target sums the same way. In the bounds it enters only through K.
"""
import math
import sys

KC, KQ, LOGW = 128, 64, 4  # KC, KQ: the level of l1 and ef; s160 passes its own
LOG_K = 12  # log2 of the signer's expected tries; set by --tries
CAP_EXTRA = 6  # the signer gives up after 2^(LOG_K + CAP_EXTRA) tries; this cap is the K of the bounds
DEFAULT_LIFETIME = 20  # log2 of the one-time keys allowed under one public seed
# Recovery key: FORS with FORS_K trees of 2^FORS_A leaves, as inside SLH-DSA. After q signatures of
# different messages a forgery needs all FORS_K indices of a new digest among the revealed leaves:
# probability (1 - (1 - 2^-A)^q)^K per hash. With K = 16, A = 12 that is 2^-128 at q = 16; a profile
# with a higher level takes more trees (fors_trees): K = 20 gives 2^-160 at the same q.
FORS_K, FORS_A, FORS_SIGS = 16, 12, 16
L5, L3, L12 = math.log2(5), math.log2(3), math.log2(12)


def to_bytes(bits):
    return math.ceil(bits / 8)


def rho_bits(log_lifetime, kc=KC, kq=KQ):
    """Parameter Requirement 2 of ePrint 2025/055, equation (14), with q_s = lifetime and K = the cap."""
    log_cap = LOG_K + CAP_EXTRA
    return max(
        math.ceil(kc + L5 + log_lifetime + log_cap + 1),
        math.ceil(2 * (kq + L5 + L3 + log_cap) + log_lifetime),
    )


def fors_trees(bits):
    """Trees the recovery key needs for 2^-bits after FORS_SIGS signatures: each tree gives A - log2(q) bits."""
    return math.ceil(bits / (FORS_A - math.log2(FORS_SIGS)))


def ef(log_lifetime):
    """Parameter Requirements 2 and 3 of ePrint 2025/055, equations (13), (15), (16)."""
    msg_bits = max(math.ceil(KC + L5 + 1), math.ceil(2 * (KQ + L5 + 1) + 3))
    chains = math.ceil(msg_bits / LOGW)
    hash_bits = max(
        math.ceil(KC + L5 + 2 * LOGW + log_lifetime + math.log2(chains)),
        math.ceil(2 * (KQ + L5 + 2 * LOGW + log_lifetime + math.log2(chains) + L12)),
    )
    seed_bits = max(math.ceil(KC + L5 + 3), math.ceil(2 * (KQ + L5 + 2) + 5))
    return dict(N=to_bytes(hash_bits), SEED=to_bytes(seed_bits), RHO=to_bytes(rho_bits(log_lifetime)), CHAINS=chains,
                note=f"ePrint 2025/055 bounds, 2^{log_lifetime} one-time keys per seed: "
                     f"hash >= {hash_bits} bits, message hash >= {msg_bits}, seed >= {seed_bits}, rho >= {rho_bits(log_lifetime)}")


def l1(log_lifetime):
    return dict(N=16, SEED=16, RHO=to_bytes(rho_bits(log_lifetime)), CHAINS=32,
                note=f"16-byte hash values and seed as in SLH-DSA-128, 128-bit message hash, "
                     f"randomizer >= {rho_bits(log_lifetime)} bits, 2^{log_lifetime} one-time keys per seed")


def s160(log_lifetime):
    """l1 one level up: every size that is 128 bits there is 160 here, and the quantum target is 80."""
    bits = 160
    rho = rho_bits(log_lifetime, bits, bits // 2)
    return dict(N=to_bytes(bits), SEED=to_bytes(bits), RHO=to_bytes(rho), CHAINS=math.ceil(bits / LOGW),
                FORS_K=fors_trees(bits),
                note=f"20-byte hash values and seed, 160-bit message hash, randomizer >= {rho} bits, "
                     f"2^{log_lifetime} one-time keys per seed")


def parse(args):
    """Returns (name, params dict with LIFETIME, target sum, expected tries)."""
    global LOG_K
    args = list(args)
    if "--tries" in args:
        i = args.index("--tries")
        LOG_K = int(args[i + 1])
        del args[i:i + 2]
    kind = args[0] if args else "l1"
    profiles = {"l1": l1, "s160": s160, "ef": ef}
    if kind not in profiles:
        sys.exit(f"unknown profile {kind!r}: the profiles are l1, s160 and ef")
    ll = int(args[1]) if len(args) > 1 else DEFAULT_LIFETIME
    p = profiles[kind](ll)
    p.setdefault("FORS_K", FORS_K)
    name = kind if ll == DEFAULT_LIFETIME else f"{kind}{ll}"
    if LOG_K != 12:
        name += f"-t{LOG_K}"
    p["LIFETIME"] = ll
    p["TARGET"], p["TRIES"] = target_sum(p["CHAINS"], 1 << LOGW)
    return name, p


def target_sum(chains, w):
    dist = [1]
    for _ in range(chains):
        nxt = [0] * (len(dist) + w - 1)
        for i, c in enumerate(dist):
            for k in range(w):
                nxt[i + k] += c
        dist = nxt
    total = w ** chains
    t = max(s for s in range(len(dist)) if dist[s] << LOG_K >= total)
    return t, total / dist[t]


def main():
    name, p = parse(sys.argv[1:])
    n, seed, rho, chains = p["N"], p["SEED"], p["RHO"], p["CHAINS"]
    assert seed + 10 <= 32 and rho <= 32 and n <= 32
    w = 1 << LOGW
    target, tries, lifetime, fors_k = p["TARGET"], p["TRIES"], p["LIFETIME"], p["FORS_K"]
    steps = chains * (w - 1) - target
    head = f"profile {name}: {p['note']}. Signer: {tries:.0f} expected tries. Verifier: {steps} chain steps."

    sol = f"""// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// GENERATED by tools/profile.py, do not edit. Must match signer/src/ts_params.rs.
// {head}
// Literals only: these are used inside assembly.
uint256 constant TS_N = {n}; // bytes per hash value
uint256 constant TS_N_SHIFT = {256 - 8 * n}; // 256 - 8 * N
uint256 constant TS_SEED_LEN = {seed};
uint256 constant TS_SEED_SHIFT = {256 - 8 * seed};
// tweak: seed | type(1) | a(4) | b(4) | c(1) | 0... The type byte, already in position (type 0 = chain step):
uint256 constant TS_TYPE_LEAF = {hex(1 << (256 - 8 * (seed + 1)))};
uint256 constant TS_TYPE_NODE = {hex(2 << (256 - 8 * (seed + 1)))};
uint256 constant TS_TYPE_MSG = {hex(3 << (256 - 8 * (seed + 1)))};
uint256 constant TS_A_SHIFT = {256 - 8 * (seed + 5)};
uint256 constant TS_B_SHIFT = {256 - 8 * (seed + 9)};
uint256 constant TS_B_UNIT = {hex(1 << (256 - 8 * (seed + 9)))}; // 1 in the b field: the next chain
uint256 constant TS_STEP_BYTE = {seed + 9}; // offset of c inside the tweak word
uint256 constant TS_RHO_LEN = {rho};
uint256 constant TS_LOGW = {LOGW};
uint256 constant TS_WMAX = {w - 1};
uint256 constant TS_TARGET = {target};
uint256 constant TS_LOG_LIFETIME = {lifetime}; // log2 of the one-time keys allowed under one public seed
uint256 constant TS_MAX_LEAF = {1 << lifetime};
uint256 constant TS_TOP_SHIFT = {256 - LOGW};
uint256 constant TS_CHAINS_OFF = {4 + rho}; // leaf(4) | rho
uint256 constant TS_SIG_FIXED = {4 + rho + chains * n}; // ... | chain values
uint256 constant TS_LEAF_LEN = {32 + chains * n}; // tweak | chain ends
uint256 constant TS_CHAINS_LEN = {chains * n}; // all chain values of a signature

// Recovery key (TSFORS.sol): tweak types 4..7, c is the byte after b.
uint256 constant TS_C_SHIFT = {256 - 8 * (seed + 10)};
uint256 constant TS_TYPE_FORS_LEAF = {hex(4 << (256 - 8 * (seed + 1)))};
uint256 constant TS_TYPE_FORS_NODE = {hex(5 << (256 - 8 * (seed + 1)))};
uint256 constant TS_TYPE_FORS_ROOTS = {hex(6 << (256 - 8 * (seed + 1)))};
uint256 constant TS_TYPE_FORS_MSG = {hex(7 << (256 - 8 * (seed + 1)))};
uint256 constant TS_FORS_K = {fors_k}; // trees
uint256 constant TS_FORS_A = {FORS_A}; // height of each tree
uint256 constant TS_FORS_IDX_SHIFT = {256 - FORS_A};
uint256 constant TS_FORS_SIG = {rho + fors_k * (FORS_A + 1) * n}; // rho | K x (secret leaf value | A siblings)
uint256 constant TS_FORS_ROOTS_LEN = {32 + fors_k * n}; // tweak | K roots
uint256 constant TS_FORS_MSG_LEN = {64 + rho}; // tweak | rho | msgHash
uint256 constant TS_MSG_OFF = {32 + rho}; // tweak | rho | msgHash
uint256 constant TS_MSG_LEN = {64 + rho};
uint256 constant TS_CHAIN_IN = {32 + n}; // tweak | x
uint256 constant TS_NODE_R = {32 + n}; // tweak | left | right
uint256 constant TS_NODE_IN = {32 + 2 * n};

// Names of the two schemes with every size, hashed: what an account reports to a wallet.
bytes32 constant TS_SCHEME_ID = keccak256("TS-XMSS-keccak256/N{n}/S{seed}/R{rho}/C{chains}/T{target}/L{lifetime}");
bytes32 constant TS_FORS_SCHEME_ID = keccak256("TS-FORS-keccak256/N{n}/S{seed}/R{rho}/K{fors_k}/A{FORS_A}");
uint256 constant TS_FORS_SIGS = {FORS_SIGS}; // recoveries at full strength
"""
    rs = f"""// GENERATED by tools/profile.py, do not edit. Must match src/libraries/TSParams.sol.
// {head}
/// Name and every size: a wallet made for one parameter set is refused by a signer built for another.
pub const PROFILE: &str = "{name}/N{n}/S{seed}/R{rho}/C{chains}/T{target}/L{lifetime}";
pub const N: usize = {n};
pub const SEED_LEN: usize = {seed};
pub const RHO_LEN: usize = {rho};
pub const LOGW: usize = {LOGW};
pub const CHAINS: usize = {chains};
pub const TARGET: u32 = {target};
/// log2 of the one-time keys allowed under one public seed.
pub const LOG_LIFETIME: u32 = {lifetime};
/// Recovery key: FORS with FORS_K trees of 2^FORS_A leaves; full strength for FORS_SIGS different messages.
pub const FORS_K: usize = {fors_k};
pub const FORS_A: usize = {FORS_A};
pub const FORS_SIGS: usize = {FORS_SIGS};
/// The signer gives up on a message after this many randomizers (64 times the expected number).
pub const MAX_TRIES: u32 = {1 << (LOG_K + CAP_EXTRA)};
"""
    open("src/libraries/TSParams.sol", "w", encoding="utf-8", newline="\n").write(sol)
    open("signer/src/ts_params.rs", "w", encoding="utf-8", newline="\n").write(rs)
    print(head)
    print(f"N={n} seed={seed} rho={rho} chains={chains} target={target} sig={4 + rho + chains * n}+{n}h bytes")


if __name__ == "__main__":
    main()
