"""Draw the charts in docs/img: bench.svg and bench_pq.svg from the tables in bench/README.md, frames.svg
from the figures the frame-transaction test pins (frames/test_rolling_account_frames.py).

    python tools/bench_chart.py           draw the two SVG files
    python tools/bench_chart.py --png     also render the PNG copies the READMEs embed (needs resvg-py:
                                          uv run --with resvg-py python tools/bench_chart.py --png)

The numbers are read from the tables, never typed here: a chart cannot disagree with the page it
illustrates. While reading them the script also checks the two computed columns of every row. CI redraws
the charts and fails if the committed SVG files differ.

Static images for posts: one horizontal bar per verifier, verification gas plus the calldata price of the
signature (16 gas per byte), sorted by the total. Names and numbers are in text ink, never in the series
colour.
"""
import ast
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "bench", "README.md")

# Rows of the hash-based chart: label, description, name of the row in the table.
HASH = [
    ("rolling-xmss", "128-bit hashes · 4 keys per transaction", "rolling-xmss `l1`, tree of 4, the account's"),
    ("rolling-xmss", "208-bit hashes · stateful (1,024 keys)", "rolling-xmss `ef`, tree of 1,024"),
    ("rolling-xmss", "128-bit hashes · stateful (1,024 keys)", "rolling-xmss `l1`, tree of 1,024"),
    ("E-SHRINCS WOTS+C *", "one key per transaction · no tree", "E-SHRINCS WOTS+C, w = 16"),
    ("QVault", "stateful (1,024 keys)", "QVault"),
    ("RivaLabs FORS+C", "one key per transaction", "RivaLabs FORS+C"),
    ("RivaLabs WOTS+C", "one key per transaction · no tree", "RivaLabs WOTS+C"),
    ("leanSphincs-s (SPHINCS-)", "stateless", "leanSphincs-s (SPHINCS-)"),
    ("leanSphincs-f (SPHINCS-)", "stateless", "leanSphincs-f (SPHINCS-)"),
    ("leanSphincs (SPHINCS-)", "stateless", "leanSphincs (SPHINCS-)"),
    ("Quanta", "stateful (1,024 keys)", "Quanta"),
]
# Every scheme family, the cheapest verifier of each other project and both parameter sets of this one.
# Lattice figures: the authors' own build.
ALL = [
    ("rolling-xmss", "hash-based · 4 keys per transaction", "rolling-xmss `l1`, tree of 4, the account's"),
    ("rolling-xmss", "hash-based · stateful (1,024 keys)", "rolling-xmss `l1`, tree of 1,024"),
    ("rolling-xmss", "hash-based · 208-bit · 1,024 keys", "rolling-xmss `ef`, tree of 1,024"),
    ("E-SHRINCS WOTS+C *", "hash-based · one key per transaction", "E-SHRINCS WOTS+C, w = 16"),
    ("QVault", "hash-based · stateful (1,024 keys)", "QVault"),
    ("RivaLabs FORS+C", "hash-based · one key per transaction", "RivaLabs FORS+C"),
    ("RivaLabs WOTS+C", "hash-based · one key per transaction", "RivaLabs WOTS+C"),
    ("leanSphincs-s (SPHINCS-)", "hash-based · stateless", "leanSphincs-s (SPHINCS-)"),
    ("Quanta", "hash-based · stateful (1,024 keys)", "Quanta"),
    ("ZKNOX ETHFALCON", "lattice · Falcon-512", "ZKNOX ETHFALCON, `ZKNOX_falcon8`"),
    ("ZKNOX ETHDILITHIUM", "lattice · ML-DSA-44", "ZKNOX ETHDILITHIUM, `ZKNOX_dilithium`"),
    ("WOTS-39 (w = 16)", "hash-based · one-time", "WOTS-39, w = 16"),
]


def read_tables():
    """Every table row of the page as name -> (signature bytes, verification gas), and the date of the results."""
    text = open(PAGE, encoding="utf-8").read()
    date = re.search(r"Results on (\d{4}-\d{2}-\d{2})", text).group(1)
    rows = {}
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) != 6 or not re.fullmatch(r"[\d,]+ B", cells[2]):
            continue
        number = lambda cell: int(re.match(r"[\d,]+", cell).group().replace(",", ""))
        size, verify, with16, at64 = number(cells[2]), number(cells[3]), number(cells[4]), number(cells[5])
        if with16 != verify + 16 * size or at64 != 64 * size:
            sys.exit(f"bench/README.md, row {cells[0]!r}: the computed columns do not follow from {size} B and {verify} gas")
        rows[cells[0]] = (size, verify)
    return rows, date


def resolve(chart, rows):
    missing = [row for _, _, row in chart if row not in rows]
    if missing:
        sys.exit(f"bench/README.md has no table row named {missing}")
    return [(name, kind) + rows[row] for name, kind, row in chart]


BLUE, ORANGE, INK, INK2, GRID, SURFACE = "#257de0", "#f47230", "#191919", "#666666", "#e6e6e6", "#ffffff"
W, LEFT, RIGHT, TOP, ROW, BAR = 1100, 330, 110, 118, 46, 20
fmt = lambda n: f"{n:,}"
# Under a chart that has a row marked with an asterisk.
NOTE = "* E-SHRINCS publishes no contract. Its verifier was written in this repository from its specification."


def draw(path, data, title, subtitle, label, xmax, step):
    rows = sorted(((n, k, b, v, v + 16 * b) for n, k, b, v in data), key=lambda r: r[4])
    plot = W - LEFT - RIGHT
    noted = any(name.endswith("*") for name, *_ in rows)
    H = TOP + ROW * len(rows) + 64 + (26 if noted else 0)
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
    if noted:
        o.append(f'<text x="24" y="{H - 18}" font-size="12" fill="{INK2}">{NOTE}</text>')
    o.append('</svg>')
    open(path, "w", encoding="utf-8", newline="\n").write("\n".join(o) + "\n")
    print("wrote", os.path.relpath(path, ROOT).replace(os.sep, "/"), W, "x", H)


def frames_figures():
    """Gas of the three frame transactions, from the table the specification checks the receipts against."""
    test = open(os.path.join(ROOT, "frames", "test_rolling_account_frames.py"), encoding="utf-8").read()
    for node in ast.parse(test).body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "GAS":
            gas = ast.literal_eval(node.value)
    sizes = json.load(open(os.path.join(ROOT, "gas", "old-rules", "l1.json"), encoding="utf-8"))
    ours = int(sizes["Rolling signature bytes (h=2)"])
    return [  # name, description, gas
        ("secp256k1", "not post-quantum · 65-byte signature", gas["secp256k1"]),
        ("rolling-xmss", f"contract verifier · {fmt(ours)}-byte signature", gas["call"]),
        ("leanSPHINCS", "built into the EIP · 7,740-byte signature", gas["leansphincs"]),
    ]


def draw_frames(path, rows, xmax=600000, step=100000):
    """One bar per sender. Larger type than the benchmark charts: this one is made to be read in a feed."""
    left, right, top, row, bar = 330, 130, 122, 96, 40
    plot = W - left - right
    H = top + row * len(rows) + 70
    x = lambda g: left + plot * g / xmax
    title = "Gas for one call sent as an EIP-8141 frame transaction"
    subtitle = "Whole transaction on the EIP's executable specification (ethereum/execution-specs, devnets/bogota/3)."
    o = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" '
         f'font-family="Inter, Segoe UI, Helvetica, Arial, sans-serif" role="img" aria-label="{title}: '
         + ", ".join(f"{n} {fmt(g)}" for n, _, g in rows) + '">',
         f'<rect width="{W}" height="{H}" fill="{SURFACE}"/>',
         f'<text x="24" y="44" font-size="26" font-weight="600" fill="{INK}">{title}</text>',
         f'<text x="24" y="74" font-size="15" fill="{INK2}">{subtitle}</text>']
    for g in range(0, xmax + 1, step):
        gx = x(g)
        o.append(f'<line x1="{gx:.1f}" y1="{top - 10}" x2="{gx:.1f}" y2="{top + row * len(rows)}" stroke="{GRID}" stroke-width="1"/>')
        o.append(f'<text x="{gx:.1f}" y="{top + row * len(rows) + 24}" font-size="14" fill="{INK2}" text-anchor="middle">{g // 1000}k</text>')
    o.append(f'<text x="{left + plot / 2:.1f}" y="{top + row * len(rows) + 52}" font-size="14" fill="{INK2}" text-anchor="middle">gas</text>')
    for i, (name, kind, gas) in enumerate(rows):
        y = top + row * i + (row - bar) / 2
        w, r = x(gas) - left, 4
        weight = "700" if name == "rolling-xmss" else "400"
        o.append(f'<text x="{left - 14}" y="{y + 17}" font-size="19" font-weight="{weight}" fill="{INK}" text-anchor="end">{name}</text>')
        o.append(f'<text x="{left - 14}" y="{y + 38}" font-size="14" fill="{INK2}" text-anchor="end">{kind}</text>')
        o.append(f'<path d="M{left},{y} h{w - r:.1f} a{r},{r} 0 0 1 {r},{r} v{bar - 2 * r} a{r},{r} 0 0 1 -{r},{r} h-{w - r:.1f} z" fill="{BLUE}">'
                 f'<title>{name}: {fmt(gas)} gas</title></path>')
        o.append(f'<text x="{x(gas) + 10:.1f}" y="{y + 27}" font-size="20" font-weight="{weight}" fill="{INK}">{fmt(gas)}</text>')
    o.append('</svg>')
    open(path, "w", encoding="utf-8", newline="\n").write("\n".join(o) + "\n")
    print("wrote", os.path.relpath(path, ROOT).replace(os.sep, "/"), W, "x", H)


def main():
    rows, date = read_tables()
    out = os.path.join(ROOT, "docs", "img")
    draw(os.path.join(out, "bench.svg"), resolve(HASH, rows),
         "Gas to verify one hash-based signature on the EVM",
         f"Verification plus 16 gas per signature byte. One harness, same compiler settings and procedure for all, {date}.",
         "Gas to verify one hash-based signature on the EVM, eight verifiers, ours with the tree the account uses and with a tree of 1,024 keys",
         180000, 30000)
    draw(os.path.join(out, "bench_pq.svg"), resolve(ALL, rows),
         "Gas to verify one post-quantum signature on the EVM, without precompiles",
         f"Verification plus 16 gas per signature byte. Hash-based: one harness. Lattice: the authors' own build and benchmark. {date}.",
         "Gas to verify one post-quantum signature on the EVM without precompiles: hash-based and lattice verifiers",
         600000, 100000)
    draw_frames(os.path.join(out, "frames.svg"), frames_figures())
    if "--png" in sys.argv[1:]:
        import resvg_py
        for name in ("bench", "bench_pq", "frames"):
            png = bytes(resvg_py.svg_to_bytes(svg_path=os.path.join(out, name + ".svg"), zoom=2))
            open(os.path.join(out, name + ".png"), "wb").write(png)
            print("wrote", os.path.join(out, name + ".png"))


if __name__ == "__main__":
    main()
