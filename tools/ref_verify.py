"""Second, independent implementation of TS-XMSS verification, written from docs/SPEC.md only.

    python tools/ref_verify.py                 the committed vectors
    python tools/ref_verify.py fuzz 2000 7     2000 random valid and damaged signatures from the signer

It shares no code with the Rust signer or the Solidity verifier, including the hash: Keccak-256 is
implemented here from the Keccak specification. It reads the sizes of the current parameter set from
signer/src/ts_params.rs, checks every vector in test/vectors/ts.json and compares its verdict with the
one recorded by the Rust reference. A disagreement means the specification and an implementation differ.
"""
import json
import re
import sys

# ---------------------------------------------------------------- Keccak-256 (original padding 0x01)
RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
      0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
      0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
      0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
MASK = (1 << 64) - 1


def rol(x, n):
    return ((x << n) | (x >> (64 - n))) & MASK if n else x


def keccak_f(a):
    for rc in RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = rol(a[x][y], ROT[x][y])
        a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data):
    rate = 136
    p = bytearray(data) + b"\x01" + b"\x00" * ((-len(data) - 1) % rate)
    p[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(p), rate):
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(p[off + 8 * i:off + 8 * i + 8], "little")
        a = keccak_f(a)
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"

# ---------------------------------------------------------------- parameters of the current profile
src = open("signer/src/ts_params.rs", encoding="utf-8").read()
const = lambda name: int(re.search(rf"pub const {name}: \w+ = (\d+);", src).group(1))
N, SEED_LEN, RHO_LEN, CHAINS, TARGET = (const(k) for k in ("N", "SEED_LEN", "RHO_LEN", "CHAINS", "TARGET"))
WMAX = 15  # base 16


def tweak(seed, typ, a, b, c):
    """seed | type(1) | a(be32) | b(be32) | c(1) | zero padding, one 32-byte word."""
    t = seed + bytes([typ]) + a.to_bytes(4, "big") + b.to_bytes(4, "big") + bytes([c])
    return t + b"\x00" * (32 - len(t))


def hn(data):
    return keccak256(data)[:N]


def verify(seed, height, root, msg, sig):
    """SPEC.md, section Verification."""
    if len(sig) != 4 + RHO_LEN + N * CHAINS + N * height:
        return False
    leaf = int.from_bytes(sig[:4], "big")
    rho = sig[4:4 + RHO_LEN]
    d = int.from_bytes(keccak256(tweak(seed, 3, leaf, 0, 0) + rho + msg), "big")
    digits = [(d >> (256 - 4 * (i + 1))) & 15 for i in range(CHAINS)]
    if sum(digits) != TARGET:
        return False
    at = lambda k: sig[4 + RHO_LEN + N * k:4 + RHO_LEN + N * (k + 1)]
    ends = b""
    for i, di in enumerate(digits):
        x = at(i)
        for step in range(di, WMAX):  # a value at position j is hashed with step j to reach j + 1
            x = hn(tweak(seed, 0, leaf, i, step) + x)
        ends += x
    node = hn(tweak(seed, 1, leaf, 0, 0) + ends)
    idx = leaf
    for j in range(1, height + 1):
        sib = at(CHAINS + j - 1)
        left, right = (node, sib) if idx & 1 == 0 else (sib, node)
        idx >>= 1
        node = hn(tweak(seed, 2, j, idx, 0) + left + right)
    return node == root


def fuzz(count, seed):
    """Compare verdicts with the Rust reference on `count` random valid and damaged signatures."""
    import subprocess
    import os
    exe = os.path.join("signer", "target", "release", "signer")
    if not os.path.exists(exe) and os.path.exists(exe + ".exe"):
        exe += ".exe"
    out = subprocess.run([exe, "ts-fuzz", str(count), str(seed)], capture_output=True, text=True, check=True).stdout
    unhex = lambda s: bytes.fromhex(s[2:])
    bad = accepted = 0
    lines = out.splitlines()
    if len(lines) != count:
        sys.exit(f"fuzz: asked the signer for {count} cases and got {len(lines)}; is the signer built from this tree?")
    for line in lines:
        v = json.loads(line)
        got = verify(unhex(v["pubSeed"]), v["height"], unhex(v["root"]), unhex(v["msg"]), unhex(v["sigBytes"]))
        accepted += got
        if got != v["valid"]:
            bad += 1
            print("MISMATCH", line[:200])
    print(f"fuzz: {count} cases (seed {seed}), {accepted} valid, {count - accepted} rejected, {bad} disagreements")
    if count >= 100 and (accepted == 0 or accepted == count):
        sys.exit("fuzz: the cases were all valid or all damaged, so the two verdicts were never both exercised")
    return bad


FORS_K, FORS_A = const("FORS_K"), const("FORS_A")


def fors_verify(seed, key, msg, sig):
    """SPEC.md, section Recovery key."""
    if len(sig) != RHO_LEN + FORS_K * (FORS_A + 1) * N:
        return False
    r = sig[:RHO_LEN]
    d = int.from_bytes(keccak256(tweak(seed, 7, 0, 0, 0) + r + msg), "big")
    roots = b""
    for i in range(FORS_K):
        idx = (d >> (256 - FORS_A * (i + 1))) & ((1 << FORS_A) - 1)
        off = RHO_LEN + i * (FORS_A + 1) * N
        node = hn(tweak(seed, 4, i, idx, 0) + sig[off:off + N])
        for h in range(1, FORS_A + 1):
            sib = sig[off + h * N:off + (h + 1) * N]
            left, right = (node, sib) if idx & 1 == 0 else (sib, node)
            idx >>= 1
            node = hn(tweak(seed, 5, i, idx, h) + left + right)
        roots += node
    return hn(tweak(seed, 6, 0, 0, 0) + roots) == key


def check_file(path, run):
    unhex = lambda s: bytes.fromhex(s[2:])
    vectors = json.load(open(path, encoding="utf-8"))
    bad = 0
    for v in vectors:
        got = run(v, unhex)
        bad += got != v["valid"]
        print(f"{'ok ' if got == v['valid'] else 'MISMATCH'} {v['name']:24} expected {str(v['valid']):5} got {got}")
    return len(vectors), bad


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "fuzz":
        sys.exit(1 if fuzz(int(sys.argv[2]), int(sys.argv[3]) if len(sys.argv) > 3 else 1) else 0)
    n1, b1 = check_file("test/vectors/ts.json", lambda v, u: verify(u(v["pubSeed"]), v["height"], u(v["root"]), u(v["msg"]), u(v["sigBytes"])))
    n2, b2 = check_file("test/vectors/fors.json", lambda v, u: fors_verify(u(v["pubSeed"]), u(v["pk"]), u(v["msg"]), u(v["sigBytes"])))
    print(f"{n1} TS-XMSS and {n2} FORS vectors, {b1 + b2} disagreements "
          f"(N={N}, seed={SEED_LEN}, rho={RHO_LEN}, chains={CHAINS}, target={TARGET}, FORS {FORS_K}x2^{FORS_A})")
    sys.exit(1 if b1 + b2 else 0)


if __name__ == "__main__":
    main()
