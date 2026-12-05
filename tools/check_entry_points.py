"""The symbolic checks in test/formal cover a fixed list of state-changing functions. This script fails
if the compiled account has a state-changing function that is not on the list, so a new entry point
cannot be added without a decision about how it is checked.

    forge build && python tools/check_entry_points.py
"""
import json
import sys

COVERED = {
    "execute", "executeBatch", "runBatch", "recover",                              # RollingAccount
    "validateUserOp", "executeFromEntryPoint", "executeBatchFromEntryPoint",       # RollingAccount4337
}
CLONE_ONLY = {"initialize"}  # RollingAccountClone: once, by the factory; covered by unit tests

ok = True
for name, extra in (("RollingAccount", set()), ("RollingAccount4337", set()), ("RollingAccountClone", CLONE_ONLY)):
    abi = json.load(open(f"out/{name}.sol/{name}.json", encoding="utf-8"))["abi"]
    changing = {e["name"] for e in abi if e["type"] == "function" and e["stateMutability"] in ("nonpayable", "payable")}
    unknown = changing - COVERED - extra
    print(f"{name}: {len(changing)} state-changing functions, {len(unknown)} not covered {sorted(unknown) or ''}")
    ok = ok and not unknown
sys.exit(0 if ok else 1)
