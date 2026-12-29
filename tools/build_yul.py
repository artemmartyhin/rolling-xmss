"""Compile the Yul files under frames/ and write the creation code next to them.

    python tools/build_yul.py

frames/FrameEnv.yul, frames/RollingAccountFramesOnly.yul and the three files in frames/keystore/ use the
frame opcodes of EIP-8141 as raw bytes, which forge does not compile, so their bytecode is committed as .bin files. This rebuilds the .bin
files with the compiler forge has already downloaded (solc 0.8.28, `--strict-assembly --optimize`). CI runs
it and fails if a committed file differs from what its source produces.
"""
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERSION = "0.8.28"
SOURCES = [
    "FrameEnv",
    "RollingAccountFramesOnly",
    "keystore/RollingKeyAuthenticator",
    "keystore/RollingSlotAuthenticator",
    "keystore/KeystoreWallet",
]


def solc():
    """The solc binary of VERSION: where forge keeps its compilers, or the one on PATH."""
    home = os.path.expanduser("~")
    name = f"solc-{VERSION}"
    places = [
        os.path.join(home, ".svm"),
        os.path.join(home, ".local", "share", "svm"),
        os.path.join(os.environ.get("XDG_DATA_HOME", ""), "svm"),
        os.path.join(home, "Library", "Application Support", "svm"),
        os.path.join(os.environ.get("APPDATA", ""), "svm"),
    ]
    for place in places:
        for binary in (name, name + ".exe"):
            path = os.path.join(place, VERSION, binary)
            if os.path.isfile(path):
                return path
    path = shutil.which("solc")
    if path and VERSION in subprocess.run([path, "--version"], capture_output=True, text=True).stdout:
        return path
    sys.exit(f"solc {VERSION} not found; run `forge build` once, which downloads it")


def main():
    compiler = solc()
    for source in SOURCES:
        path = os.path.join(ROOT, "frames", *source.split("/")) + ".yul"
        out = subprocess.run(
            [compiler, "--strict-assembly", "--optimize", "--bin", path], capture_output=True, text=True
        )
        if out.returncode:
            sys.exit(out.stderr)
        lines = out.stdout.splitlines()
        code = lines[lines.index("Binary representation:") + 1].strip()
        with open(path[:-4] + ".bin", "w", encoding="utf-8", newline="\n") as f:
            f.write(code)
        print(f"frames/{source}.bin  {len(code) // 2} bytes")


if __name__ == "__main__":
    main()
