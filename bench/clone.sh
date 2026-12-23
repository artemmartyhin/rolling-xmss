#!/usr/bin/env sh
# Fetch the verifiers this stand compares against, at the commits that were measured.
# Their code is not part of this repository: mind each project's licence (QVault is AGPL-3.0).
set -e
cd "$(dirname "$0")/vendor"
get() { # name url commit
    [ -d "$1" ] || git clone -q "$2" "$1"
    git -C "$1" checkout -q "$3" 2>/dev/null || {
        git -C "$1" fetch -q origin "$3" # a commit no branch points to any more: needs the full hash
        git -C "$1" checkout -q "$3"
    }
}
get qvault   https://github.com/regitxx/qvault            3954528
get quanta   https://github.com/dilukangelosl/quanta      14c2d3d
get SPHINCS- https://github.com/nconsigny/SPHINCS-        61b63f1
get NiceTry  https://github.com/RivaLabs-Core/NiceTry     f7ef54c
get wots39   https://github.com/opus-lux/wots39           169c6e0
get NiceTry-wotsc https://github.com/RivaLabs-Core/NiceTry 40a1286d18dee2a92631da82a52e484fa9a3628c
