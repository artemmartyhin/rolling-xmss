#!/usr/bin/env sh
# Lattice verifiers, built the way their authors ship them (solc 0.8.30, via_ir, 1,000,000 runs), and
# their own benchmarks. Their code is not part of this repository.
#
# These benchmarks need FFI switched on, which lets a test run commands on your machine. The tests run
# here use it for one thing, `cat` of a hex file with the bytecode of a Keccak helper. Read
# test/Benchmarks.t.sol (ETHFALCON), test/F1600Helper.sol and test/dilithiumKATS.t.sol (ETHDILITHIUM)
# before you run this. The two ML-DSA-44 benchmarks that call a Python signer are left out.
set -e
cd "$(dirname "$0")/vendor"
get() { # name url commit
    [ -d "$1" ] || git clone -q --no-recurse-submodules "$2" "$1"
    git -C "$1" fetch -q origin "$3" 2>/dev/null || true
    git -C "$1" checkout -q "$3"
    git -C "$1" submodule update --init -q
}
get ETHFALCON    https://github.com/ZKNoxHQ/ETHFALCON    78e591f   # branch exp/pq-verifier-gas
get ETHDILITHIUM https://github.com/ZKNoxHQ/ETHDILITHIUM 742604e   # branch mldsa-verity

echo "== Falcon-512 and Falcon-1024 (the lines '8-LANE cost')"
(cd ETHFALCON && forge test --match-path test/Benchmarks.t.sol --match-test "testBenchVerifyNIST" -vv | grep "cost")

echo "== ML-DSA-65 and ML-DSA-87 ('Gas used')"
(cd ETHDILITHIUM && forge test --match-path test/benchmarks.t.sol --match-test "testMLDSA65|testMLDSA87" -vv | grep -E "PASS|Gas used")

echo "== ML-DSA-44 (the gas of the call ZKNOX_dilithium::verify in the trace)"
(cd ETHDILITHIUM && forge test --match-path test/dilithiumKATS.t.sol -vvvv | grep "ZKNOX_dilithium::verify" | cut -c1-60)
