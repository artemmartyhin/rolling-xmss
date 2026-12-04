"""Evaluate the security bound of ePrint 2025/055 for a parameter set.

    python tools/security_bounds.py l1
    python tools/security_bounds.py ef
    python tools/security_bounds.py l1 --tree-height 2      (default)

Takes the same arguments as tools/profile.py and writes nothing.

Theorem 1 / Corollary 2 of the paper bound the forging advantage by five terms. Table 1 gives a
heuristic bound for each hash property when the tweakable hash is modelled as a random oracle, for
classical and for quantum adversaries. This script plugs our sizes into those bounds and reports, per
term, the k for which advantage / running time <= 2^-k, following Section 6 of the paper: a bound
linear in the number of queries q gives k directly, a bound quadratic in q gives half the exponent.
The scheme's level is the smallest k minus log2(5) for the union over the five terms.

Reading the result: the two terms with a lifetime factor in front (undetectability, preimage) come from
a guessing argument in the proof, a reduction loss, not from a known attack. The tight proof of ePrint
2022/346 for the same building blocks has no such factor because it assumes MULTI-target preimage
resistance and undetectability for distinct tweaks. The "tight" column evaluates the same table without
the guessing factor; it is what the SPHINCS+ line of work, and the l1 profile, rely on.
"""
import math
import sys

sys.path.insert(0, __file__.rsplit("tools", 1)[0] + "tools")
import profile as prof  # noqa: E402

log2 = math.log2


def bounds(p, name):
    h, pbits, rbits = 8 * p["N"], 8 * p["SEED"], 8 * p["RHO"]
    v, w, ll = p["CHAINS"], prof.LOGW, p["LIFETIME"]
    vw = v * w
    log_cap = prof.LOG_K + prof.CAP_EXTRA  # K of the bound: the cap on signer tries
    guess = ll + log2(v) + w  # L * v * 2^w, the guessing factor of Game 5
    rows = []

    def add(term, where, classical, quantum, loss_c=0.0, loss_q=0.0):
        rows.append((term, where, classical - loss_c, quantum - loss_q, classical, quantum))

    # SM-TCR: (2q+1)/|H| + 2q/|P| classical, 32(q+1)^2/|H| + 32q^2/|P| quantum. Used three times.
    tcr_c = -log2(2 * 2.0 ** -h + 2 * 2.0 ** -pbits)
    tcr_q = min((h - 5) / 2, (pbits - 5) / 2)
    add("collision in the tree or a chain", "SM-TCR of the hash, 3 uses", tcr_c - log2(3), tcr_q - log2(3) / 2)

    # SM-rTCR: (q'+1)/2^vw + q' p K/|R| classical; 8(q'+1)^2/2^vw + 3pK/2 sqrt(q'/|R|) quantum, p = q_s <= L
    rtcr_c = -log2(2.0 ** -vw + 2.0 ** (ll + log_cap - rbits))
    rtcr_q = min((vw - 3) / 2, (rbits - ll) / 2 - log_cap - log2(1.5))
    add("two messages with one codeword", "SM-rTCR of the message hash", rtcr_c, rtcr_q)

    # SM-UD: q/|H| classical, 12q/sqrt|H| quantum; weight L v 2^w * 2^w
    add("chain value told from random", "SM-UD, weight L*v*2^(2w)", h, h / 2 - log2(12), guess + w, guess + w)

    # SM-PRE: (q+1)/|H| + (q+1)/|M'| classical; 8(q+1)^2/|H| + 12(q+1)/sqrt|M'| quantum; weight L v 2^w
    add("chain step inverted", "SM-PRE, weight L*v*2^w", h - 1, min((h - 3) / 2, h / 2 - log2(12)), guess, guess)

    union = log2(5)
    print(f"profile {name}: hash {h} bits, seed {pbits}, randomizer {rbits}, message hash {vw} bits "
          f"({v} chains), lifetime 2^{ll}, signer tries capped at 2^{log_cap}\n")
    print(f"{'term':34} {'property':30} {'paper bound':>17} {'tight':>17}")
    print(f"{'':34} {'':30} {'classic  quantum':>17} {'classic  quantum':>17}")
    for term, where, c, q, tc, tq in rows:
        print(f"{term:34} {where:30} {c:8.1f} {q:8.1f} {tc:8.1f} {tq:8.1f}")
    c, q = min(r[2] for r in rows) - union, min(r[3] for r in rows) - union
    tc, tq = min(r[4] for r in rows) - union, min(r[5] for r in rows) - union
    print(f"\n{'level (smallest term - log2 5)':65} {c:8.1f} {q:8.1f} {tc:8.1f} {tq:8.1f}")
    print("target of the paper: 128 classical, 64 quantum")
    return c, q, tc, tq


if __name__ == "__main__":
    args = [a for a in sys.argv[1:]]
    name, p = prof.parse(args)
    bounds(p, name)
