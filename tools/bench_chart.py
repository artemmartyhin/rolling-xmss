"""Draw docs/img/bench.svg and docs/img/bench_pq.svg from the figures in bench/README.md.

    python tools/bench_chart.py

Static images for posts: one horizontal bar per verifier, verification gas plus the calldata price of the
signature (16 gas per byte), sorted by the total. Colours: slots 1 and 2 of a palette checked for
colour-blind separation; names and numbers are in text ink, never in the series colour.
"""
HASH = [  # name, kind, signature bytes, verification gas
    ("rolling-xmss", "208-bit hashes · stateful (1,024 keys)", 1198, 26498),
    ("rolling-xmss", "128-bit hashes · stateful (1,024 keys)", 700, 24179),
    ("QVault", "stateful (1,024 keys)", 916, 46759),
    ("RivaLabs FORS+C", "one key per transaction", 2448, 33124),
    ("RivaLabs WOTS+C", "one key per transaction · no tree", 468, 67593),
    ("leanSphincs-s (SPHINCS-)", "stateless", 4164, 40216),
    ("leanSphincs-f (SPHINCS-)", "stateless", 4660, 45352),
    ("leanSphincs (SPHINCS-)", "stateless", 5684, 54434),
    ("Quanta", "stateful (1,024 keys)", 2656, 122440),
]
# Every scheme family, the cheapest verifier of each other project and both parameter sets of this one.
# Lattice figures: the authors' own build.
ALL = [
    ("rolling-xmss", "hash-based · 128-bit hashes", 700, 24179),
    ("rolling-xmss", "hash-based · 208-bit hashes", 1198, 26498),
    ("QVault", "hash-based · stateful (1,024 keys)", 916, 46759),
    ("RivaLabs FORS+C", "hash-based · one key per transaction", 2448, 33124),
    ("RivaLabs WOTS+C", "hash-based · one key per transaction", 468, 67593),
    ("leanSphincs-s (SPHINCS-)", "hash-based · stateless", 4164, 40216),
    ("Quanta", "hash-based · stateful (1,024 keys)", 2656, 122440),
    ("ZKNOX ETHFALCON", "lattice · Falcon-512", 1064, 344168),
    ("ZKNOX ETHDILITHIUM", "lattice · ML-DSA-44", 2420, 485485),
    ("WOTS-39 (w = 16)", "hash-based · one-time", 2144, 505230),
]
BLUE, ORANGE, INK, INK2, GRID, SURFACE = "#257de0", "#f47230", "#191919", "#666666", "#e6e6e6", "#ffffff"
W, LEFT, RIGHT, TOP, ROW, BAR = 1100, 330, 110, 118, 46, 20
fmt = lambda n: f"{n:,}"


def draw(path, data, title, subtitle, label, xmax, step):
    rows = sorted(((n, k, b, v, v + 16 * b) for n, k, b, v in data), key=lambda r: r[4])
    plot = W - LEFT - RIGHT
    H = TOP + ROW * len(rows) + 64
    x = lambda g: LEFT + plot * g / xmax
    o = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" '
         f'font-family="Inter, Segoe UI, Helvetica, Arial, sans-serif" role="img" aria-label="{label}">',
         f'<rect width="{W}" height="{H}" fill="{SURFACE}"/>',
         f'<text x="24" y="38" font-size="22" font-weight="600" fill="{INK}">{title}</text>',
         f'<text x="24" y="62" font-size="14" fill="{INK2}">{subtitle}</text>',
         # legend
         f'<rect x="24" y="80" width="14" height="14" rx="3" fill="{BLUE}"/><text x="44" y="92" font-size="13" fill="{INK2}">Verification</text>',
         f'<rect x="140" y="80" width="14" height="14" rx="3" fill="{ORANGE}"/><text x="160" y="92" font-size="13" fill="{INK2}">Signature bytes in calldata</text>']
    for g in range(0, xmax + 1, step):
        gx = x(g)
        o.append(f'<line x1="{gx:.1f}" y1="{TOP - 8}" x2="{gx:.1f}" y2="{TOP + ROW * len(rows)}" stroke="{GRID}" stroke-width="1"/>')
        o.append(f'<text x="{gx:.1f}" y="{TOP + ROW * len(rows) + 20}" font-size="12" fill="{INK2}" text-anchor="middle">{g // 1000}k</text>')
    o.append(f'<text x="{LEFT + plot / 2:.1f}" y="{TOP + ROW * len(rows) + 44}" font-size="12" fill="{INK2}" text-anchor="middle">gas</text>')
    for i, (name, kind, nbytes, ver, total) in enumerate(rows):
        y = TOP + ROW * i + (ROW - BAR) / 2
        w1, w2 = x(ver) - LEFT, x(total) - x(ver)
        weight = "600" if name == "rolling-xmss" else "400"
        o.append(f'<text x="{LEFT - 12}" y="{y + 9}" font-size="14" font-weight="{weight}" fill="{INK}" text-anchor="end">{name}</text>')
        o.append(f'<text x="{LEFT - 12}" y="{y + 25}" font-size="12" fill="{INK2}" text-anchor="end">{kind} · {fmt(nbytes)}-byte signature</text>')
        o.append(f'<rect x="{LEFT}" y="{y}" width="{w1 - 1:.1f}" height="{BAR}" fill="{BLUE}"><title>{name}: verification {fmt(ver)} gas</title></rect>')
        # second segment: 2px surface gap, rounded outer end
        sx, r = LEFT + w1 + 1, 4
        o.append(f'<path d="M{sx:.1f},{y} h{w2 - 1 - r:.1f} a{r},{r} 0 0 1 {r},{r} v{BAR - 2 * r} a{r},{r} 0 0 1 -{r},{r} h-{w2 - 1 - r:.1f} z" fill="{ORANGE}">'
                 f'<title>{name}: signature {fmt(nbytes)} bytes, {fmt(16 * nbytes)} gas</title></path>')
        o.append(f'<text x="{x(total) + 8:.1f}" y="{y + 15}" font-size="14" font-weight="{weight}" fill="{INK}">{fmt(total)}</text>')
    o.append('</svg>')
    open(path, "w", encoding="utf-8", newline="\n").write("\n".join(o) + "\n")
    print("wrote", path, W, "x", H)


draw("docs/img/bench.svg", HASH,
     "Gas to verify one hash-based signature on the EVM",
     "Verification plus 16 gas per signature byte. One stand, same compiler settings and procedure for all, 2026-12-22.",
     "Gas to verify one hash-based signature on the EVM, seven verifiers, ours in two parameter sets",
     180000, 30000)
draw("docs/img/bench_pq.svg", ALL,
     "Gas to verify one post-quantum signature on the EVM, without precompiles",
     "Verification plus 16 gas per signature byte. Hash-based: one stand. Lattice: the authors' own build and benchmark. 2026-12-22.",
     "Gas to verify one post-quantum signature on the EVM without precompiles: hash-based and lattice verifiers",
     600000, 100000)
