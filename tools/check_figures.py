"""Hold the documents to the measured figures.

    python tools/check_figures.py

Every figure below is produced by a test, not typed:

  old:<name>     gas/old-rules/l1.json, written by `forge test`
  new:<name>     gas/amsterdam/l1.json, written by `FOUNDRY_PROFILE=amsterdam forge test`
  old-ef:<name>, new-ef:<name>  the same two for the `ef` parameter set (ef.json), written by the same
                 commands after `python tools/profile.py ef` and the steps the README lists under "Run"
  old-s160:<name>, new-s160:<name>  the same for the `s160` parameter set (s160.json)
  frames:<name>  the GAS and FRAME_GAS tables and the two proof budgets of
                 frames/test_rolling_account_frames.py, which the executable specification checks against
                 the receipts when the test is filled. They are the figures of RollingAccountFramesOnly;
                 those of RollingAccountFrames, from the tables GAS_FRAME_ENV and FRAME_GAS_FRAME_ENV,
                 are frames:env_<name>
  native:<set>_<name>  the same two tables of frames/native/test_rolling_account_native.py for the
                 parameter set `l1` or `s160`, the account on a verifier built into a patched copy of
                 the specification; <set>_proof is the budget of its proof frame
  keystore:<name>  the GAS and FRAME_GAS_USED tables, the proof budget and the state gas of a new row of
                 frames/keystore/test_rolling_key_keystore.py: the key as a row of the Keystore of EIP-8571
  slot:<name>    the same tables of frames/keystore/test_rolling_slot_keystore.py: the key in one word of
                 the authenticator's own storage, behind a row that does not change
  bench:<row>:<column>  a table row of bench/README.md; the column is `bytes`, `verify` or `with16`

A claim names a file, a piece of text that picks the line, and the figures that line must carry. If a
figure moves, the test that measures it fails first (CI runs the tests with the snapshot in check mode);
once the snapshot is updated this script fails until the documents say the same.

Not covered, because nothing in CI measures them: the `ef 12` row, the frame transaction with `s160`
(the figures of `native:s160_...` are written in the test and CI does not fill it for that set), the
execution gas without the calldata floor in frames/README.md and
the table of signer tries of the main README, the transactions on Sepolia, which are receipts and not measurements of this tree, and the figures
of other projects in bench/README.md, which need their code.
"""
import ast
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

EXECUTE = "Rolling execute: whole transaction gas"
BATCH = "Rolling executeBatch, 2 calls: whole transaction gas"
RECOVER = "Rolling recover: whole transaction gas"
SIG = "Rolling signature bytes (h=2)"
FORS_SIG = "FORS signature bytes"
VALIDATE = "validateUserOp with prefund: whole transaction gas"
OPS = "handleOps, later operation with an empty inner call: whole transaction gas"
OPS_FIRST = "handleOps, first operation of the account (storage call): whole transaction gas"
OPS_ECDSA = "ECDSA baseline, handleOps, later operation, empty inner call: whole transaction gas"
CREATE = "createAccount (clone): whole transaction gas"
CLONE = "execute through a clone: whole transaction gas"
OPS_CLONE = "handleOps through a clone, later operation, empty inner call: whole transaction gas"
OP_SIG = "user operation signature field bytes"
L1 = "rolling-xmss `l1`, tree of 1,024"
EF = "rolling-xmss `ef`, tree of 1,024"
FALCON = "ZKNOX ETHFALCON, `ZKNOX_falcon8`"


def both(name, suffix=""):
    return [f"old{suffix}:{name}", f"new{suffix}:{name}"]


QVAULT = "QVault"
ESHRINCS = "E-SHRINCS WOTS+C, w = 16"
ACCT = "rolling-xmss `l1`, tree of 4, the account's"
ES_PACKED = "E-SHRINCS account, one slot: whole transaction gas"
ES_SPEC = "E-SHRINCS account, commitment and nonce in two slots: whole transaction gas"

CLAIMS = [
    # file, text that picks the line, figures the line must carry
    ("README.md", "**The cheapest post-quantum account", ["old:" + SIG, "new:" + EXECUTE]),
    ("README.md", "| A whole transaction, called directly", both(EXECUTE)),
    ("README.md", "| Signature | 572", ["old:" + SIG]),
    ("README.md", "| A user operation through ERC-4337", ["new:" + OPS, "new:" + OPS_ECDSA]),
    ("README.md", "| An EIP-8141 frame transaction", ["frames:call", "frames:leansphincs"]),
    ("README.md", "| Verification, next to other hash-based verifiers",
     [f"bench:{ACCT}:with16", f"bench:{L1}:with16", f"bench:{QVAULT}:with16", f"bench:{ESHRINCS}:with16"]),
    ("README.md", "Verification alone is", [f"bench:{ACCT}:verify"]),
    ("bench/README.md", "bytes at 16 gas it costs", [f"bench:{ACCT}:with16", f"bench:{ESHRINCS}:with16"]),
    ("README.md", "and put in a contract account of the same shape, costs", ["new-rivals:" + ES_PACKED]),
    ("README.md", "Amsterdam rules, against", ["new:" + EXECUTE, "old-rivals:" + ES_PACKED, "old:" + EXECUTE]),
    ("README.md", "key commitment cut to share a storage slot", ["new-rivals:" + ES_SPEC, "old-rivals:" + ES_SPEC]),
    ("bench/README.md", "| rolling-xmss, four keys per transaction", ["old:" + SIG] + both(EXECUTE)),
    ("bench/README.md", "| E-SHRINCS's key, commitment cut to 24 bytes", both(ES_PACKED, "-rivals")),
    ("bench/README.md", "| E-SHRINCS's key, 32-byte commitment as specified", both(ES_SPEC, "-rivals")),
    ("bench/README.md", "the verifier written here measures", [f"bench:{ESHRINCS}:with16"]),
    ("README.md", "| `l1` (default)", ["old:" + SIG] + both(EXECUTE)),
    ("README.md", "| With every size at 160 bits", ["old-s160:" + SIG, "new-s160:" + EXECUTE]),
    ("README.md", "| `s160`: every size", ["old-s160:" + SIG] + both(EXECUTE, "-s160")),
    ("README.md", "floor, 15,000 + 64 x 1,124", ["new-s160:" + EXECUTE]),
    ("README.md", "| `ef`: every size", ["old-ef:" + SIG] + both(EXECUTE, "-ef")),
    ("README.md", "and it costs", ["new:" + EXECUTE]),
    ("README.md", "`executeBatch` with two calls costs", ["old:" + BATCH]),
    ("README.md", "| 2^12 (default)", ["old:" + EXECUTE]),
    ("README.md", "| `validateUserOp` with prefund", both(VALIDATE)),
    ("README.md", "| `handleOps` with one user operation, empty inner call", both(OPS)),
    ("README.md", "| `handleOps`, first operation of an account", both(OPS_FIRST)),
    ("README.md", "| the same steady-state operation with `s160`", both(OPS, "-s160")),
    ("README.md", "| the same steady-state operation with `ef`", both(OPS, "-ef")),
    ("README.md", "from a minimal ECDSA account", both(OPS_ECDSA)),
    ("README.md", "for the signature's proof frame", ["frames:call"]),
    ("README.md", "from an ECDSA account and", ["frames:secp256k1", "frames:leansphincs"]),
    ("README.md", "the Solidity account with the frame path added, pays", ["frames:env_call"]),
    ("README.md", "| Create an account through the factory", both(CREATE)),
    ("README.md", "| `execute` through a clone", both(CLONE) + both(EXECUTE)),
    ("README.md", "| `handleOps` through a clone", both(OPS_CLONE)),
    ("README.md", "a FORS signature is", ["old:" + FORS_SIG, "old:" + RECOVER]),
    ("README.md", "which is its calldata floor", ["new:" + RECOVER]),
    ("README.md", "bytes and the cost", ["old-ef:" + FORS_SIG] + both(RECOVER, "-ef")),
    ("README.md", "It is the rare operation", ["old-s160:" + FORS_SIG] + both(RECOVER, "-s160")),
    ("README.md", "In a tree of 1,024 keys it is", [f"bench:{L1}:verify", f"bench:{EF}:verify"]),
    ("README.md", "Falcon-512, verifies in", [f"bench:{FALCON}:verify"]),
    ("docs/ERC-DRAFT.md", "| direct call", ["old:" + SIG] + both(EXECUTE)),
    ("docs/ERC-DRAFT.md", "| user operation through EntryPoint", both(OPS)),
    ("docs/ERC-DRAFT.md", "| the same from a minimal ECDSA account", both(OPS_ECDSA)),
    ("docs/ERC-DRAFT.md", "| recovery,", ["old:" + FORS_SIG] + both(RECOVER)),
    ("docs/ERC-DRAFT.md", "same account pays", ["frames:call"]),
    ("docs/TESTNET.md", "| `recover` with the stateless key, 3,352-byte", ["old:" + FORS_SIG, "new:" + RECOVER]),
    ("frames/README.md", "| proof, validation, roll, one call to a contract",
     ["frames:call", "frames:hot_proof", "frames:verify", "frames:roll"]),
    ("frames/README.md", "| proof, validation, roll, an ETH transfer",
     ["frames:transfer", "frames:hot_proof", "frames:verify", "frames:roll"]),
    ("frames/README.md", "| the same call, paid for by a sponsor",
     ["frames:sponsored", "frames:hot_proof", "frames:verify_sponsored", "frames:roll"]),
    ("frames/README.md", "| recovery: proof by the stateless key",
     ["frames:recovery", "frames:recovery_proof", "frames:verify_recovery", "frames:roll_recovery"]),
    ("frames/README.md", "| through `FrameEnv`: one call to a contract",
     ["frames:env_call", "frames:hot_proof", "frames:env_verify", "frames:env_roll"]),
    ("frames/README.md", "| through `FrameEnv`: an ETH transfer",
     ["frames:env_transfer", "frames:hot_proof", "frames:env_verify", "frames:env_roll"]),
    ("frames/README.md", "| through `FrameEnv`: the same call, paid for by a sponsor",
     ["frames:env_sponsored", "frames:hot_proof", "frames:env_verify_sponsored", "frames:env_roll"]),
    ("frames/README.md", "| through `FrameEnv`: recovery",
     ["frames:env_recovery", "frames:recovery_proof", "frames:env_verify_recovery", "frames:env_roll_recovery"]),
    ("frames/README.md", "| an account without code, secp256k1", ["frames:secp256k1"]),
    ("frames/README.md", "| **this account**", ["old:" + SIG, "old:" + OP_SIG, "frames:call"]),
    ("frames/README.md", "| an account that accepts one leanSPHINCS key", ["frames:leansphincs"]),
    ("frames/README.md", "A direct `execute` of `RollingAccount` costs", ["new:" + EXECUTE]),
    ("frames/README.md", "a user operation through the ERC-4337 EntryPoint costs", ["new:" + OPS]),
    ("frames/README.md", "so the budget is", ["frames:hot_proof"]),
    ("frames/README.md", "| `l1`, verifier built in",
     ["native:l1_call", "native:l1_proof", "native:l1_verify", "native:l1_roll"]),
    ("frames/README.md", "| `l1`, contract verifier, from the table at the top",
     ["frames:call", "frames:hot_proof", "frames:verify", "frames:roll"]),
    ("frames/README.md", "| `s160`, verifier built in",
     ["native:s160_call", "native:s160_proof", "native:s160_verify", "native:s160_roll"]),
    ("README.md", "transaction then costs", ["native:l1_call", "native:s160_call"]),
    ("frames/README.md", "the roll uses", ["frames:roll"]),
    ("frames/README.md", "| this account's own code, from the table at the top",
     ["frames:call", "frames:hot_proof", "frames:verify", "frames:roll"]),
    ("frames/README.md", "| a row of the Keystore |",
     ["keystore:call", "keystore:hot_proof", "keystore:verify", "keystore:add", "keystore:remove",
      "keystore:row_state"]),
    ("frames/README.md", "what a new storage slot is charged at this commit", ["keystore:row_state"]),
    ("README.md", "As a key type of the Keystore", ["keystore:call", "frames:call"]),
    ("frames/README.md", "| one word of the authenticator",
     ["slot:call", "slot:hot_proof", "slot:verify", "slot:roll"]),
    ("frames/README.md", "| a row of the Keystore, replaced",
     ["keystore:call", "keystore:hot_proof", "keystore:verify", "keystore:add", "keystore:remove",
      "keystore:row_state"]),
    ("frames/README.md", "| the account's own code, as above",
     ["frames:call", "frames:hot_proof", "frames:verify", "frames:roll"]),
    ("frames/README.md", "what it needs is a mempool rule that lets", ["slot:call"]),
    ("README.md", "the key in one word of its own storage", ["slot:call"]),
    ("bench/README.md", "Verification of a signature of this repository's default set costs", [f"bench:{L1}:verify"]),
    ("bench/README.md", "verifier found, Falcon-512, costs", [f"bench:{FALCON}:verify"]),
]


def read(path):
    return open(os.path.join(ROOT, path), encoding="utf-8").read()


def snapshot(rules, parameter_set):
    return {k: int(v) for k, v in json.loads(read(f"gas/{rules}/{parameter_set}.json")).items()}


def frames_figures():
    """The GAS and FRAME_GAS tables and the proof budgets, read from the test without running it."""
    found = {}
    for node in ast.parse(read("frames/test_rolling_account_frames.py")).body:
        if not isinstance(node, ast.Assign) or not isinstance(node.targets[0], ast.Name):
            continue
        name = node.targets[0].id
        if name in ("GAS", "FRAME_GAS"):
            found.update(ast.literal_eval(node.value))
        elif name in ("GAS_FRAME_ENV", "FRAME_GAS_FRAME_ENV"):
            found.update({"env_" + key: gas for key, gas in ast.literal_eval(node.value).items()})
        elif name == "HOT_PROOF_GAS":
            found["hot_proof"] = ast.literal_eval(node.value)
        elif name == "RECOVERY_PROOF_GAS":
            found["recovery_proof"] = ast.literal_eval(node.value)
    return found


def keystore_figures(test="test_rolling_key_keystore.py"):
    """The tables of a test that keeps the key in the Keystore of EIP-8571, or behind it."""
    found = {}
    names = {"HOT_PROOF_GAS": "hot_proof", "ROW_STATE_GAS": "row_state"}
    for node in ast.parse(read("frames/keystore/" + test)).body:
        target = node.target if isinstance(node, ast.AnnAssign) else getattr(node, "targets", [None])[0]
        if not isinstance(target, ast.Name):
            continue
        if target.id in ("GAS", "FRAME_GAS_USED"):
            found.update(ast.literal_eval(node.value))
        elif target.id in names:
            found[names[target.id]] = ast.literal_eval(node.value)
    return found


def native_figures():
    """The tables of the test on the built-in verifier, which holds one entry for each parameter set."""
    found = {}
    for node in ast.parse(read("frames/native/test_rolling_account_native.py")).body:
        if not isinstance(node, ast.Assign) or not isinstance(node.targets[0], ast.Name):
            continue
        name = node.targets[0].id
        if name in ("GAS", "FRAME_GAS", "VERIFIER_GAS"):
            # written as {set: ...}[SET]
            for parameter_set, figures in ast.literal_eval(node.value.value).items():
                if name == "VERIFIER_GAS":
                    found[parameter_set + "_proof"] = 100 + figures  # the warm access of the verifier
                else:
                    found.update({f"{parameter_set}_{key}": gas for key, gas in figures.items()})
    return found


def bench_figures():
    found = {}
    for line in read("bench/README.md").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) == 6 and re.fullmatch(r"[\d,]+ B", cells[2]):
            number = lambda cell: int(re.match(r"[\d,]+", cell).group().replace(",", ""))
            found[cells[0]] = {"bytes": number(cells[2]), "verify": number(cells[3]), "with16": number(cells[4])}
    return found


def main():
    sources = {
        "old": snapshot("old-rules", "l1"),
        "new": snapshot("amsterdam", "l1"),
        "old-ef": snapshot("old-rules", "ef"),
        "new-ef": snapshot("amsterdam", "ef"),
        "old-rivals": snapshot("old-rules", "rivals"),
        "new-rivals": snapshot("amsterdam", "rivals"),
        "old-s160": snapshot("old-rules", "s160"),
        "new-s160": snapshot("amsterdam", "s160"),
        "frames": frames_figures(),
        "native": native_figures(),
        "keystore": keystore_figures(),
        "slot": keystore_figures("test_rolling_slot_keystore.py"),
    }
    bench = bench_figures()

    def value(ref):
        kind, _, name = ref.partition(":")
        if kind == "bench":
            row, _, column = name.rpartition(":")
            return bench[row][column]
        return sources[kind][name]

    if len({frozenset(sources[k]) for k in ("old", "new", "old-ef", "new-ef", "old-s160", "new-s160")}) != 1:
        sys.exit("the snapshots in gas/ do not hold the same set of figures: run the tests for each of them again")

    failures = []
    for path, anchor, refs in CLAIMS:
        lines = [line for line in read(path).splitlines() if anchor in line]
        if len(lines) != 1:
            failures.append(f"{path}: expected one line with {anchor!r}, found {len(lines)}")
            continue
        for ref in refs:
            try:
                number = f"{value(ref):,}"
            except KeyError:
                failures.append(f"{path}: no measured figure named {ref!r}")
                continue
            if not re.search(r"(?<![\d,])" + re.escape(number) + r"(?![\d,]*\d)", lines[0]):
                failures.append(f"{path}: the line with {anchor!r} should say {number} ({ref})")

    # Two ratios the first screen of the README states in words.
    # QVault and Falcon are held against the row with a tree of 1,024 keys, E-SHRINCS, which has no tree,
    # against the row with the tree the account uses.
    for anchor, other, digits, ours in (
        ("| Verification, next to other hash-based verifiers", QVAULT, 1, L1),
        ("| Verification, next to other hash-based verifiers", ESHRINCS, 1, ACCT),
        ("| Verification, next to the fastest Solidity verifier of Falcon-512", FALCON, 0, L1),
    ):
        ratio = bench[other]["with16"] / bench[ours]["with16"]
        words = f"{ratio:.{digits}f} times"
        line = [text for text in read("README.md").splitlines() if anchor in text]
        if len(line) != 1 or words not in line[0]:
            failures.append(f"README.md: the line with {anchor!r} should say {words!r} ({other} against this repository)")
    # The closest verifier is the one of E-SHRINCS written in this repository; the closest that its own
    # authors publish is QVault. The first screen of the README names both.
    others = {name: row["with16"] for name, row in bench.items() if "rolling-xmss" not in name}
    if min(others.values()) != others[ESHRINCS]:
        failures.append("bench/README.md: E-SHRINCS is no longer the closest verifier, so the first screen of the README is wrong")
    if min(gas for name, gas in others.items() if name != ESHRINCS) != others[QVAULT]:
        failures.append("bench/README.md: QVault is no longer the closest published verifier, so the first screen of the README is wrong")

    for line in failures:
        print(line)
    print(f"{len(CLAIMS)} lines of the documents checked against the measured figures, {len(failures)} wrong")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
