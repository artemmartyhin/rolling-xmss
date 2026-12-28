"""Symbolic checks of the account's logic, and a check of the checks.

    python tools/formal.py            run test/formal with halmos (needs `halmos` or `uvx` on PATH)
    python tools/formal.py mutants    break the account in several ways; every break must be caught

Always builds from scratch: in the `formal` profile the verifiers are swapped by remapping, and forge's
incremental build has been seen to leave contracts that depend on a changed file stale there.
"""
import os
import re
import shutil
import subprocess
import sys

ACCOUNT = "src/accounts/RollingAccount.sol"
ACCOUNT_4337 = "src/accounts/RollingAccount4337.sol"

# (file, text to find, replacement, what it breaks)
MUTANTS = [
    (ACCOUNT, "ok = ok && leaf >> hotHeight == tree;", "ok = ok;",
     "a one-time key of another tree is accepted"),
    (ACCOUNT, "if (ok) _rootAndNonce = (uint256(nextRoot) & ~NONCE_MASK) | (uint256(nonce) + 1);",
     "if (ok) _rootAndNonce = (uint256(nextRoot) & ~NONCE_MASK) | uint256(nonce);",
     "the transaction number does not grow"),
    (ACCOUNT, "if (ok) _rootAndNonce = (uint256(nextRoot) & ~NONCE_MASK) | (uint256(nonce) + 1);",
     "if (ok) _rootAndNonce = (s & ~NONCE_MASK) | (uint256(nonce) + 1);",
     "the next key is not installed"),
    (ACCOUNT, "if (!ok) revert BadSignature();", "ok;",
     "a rejected signature still executes"),
    (ACCOUNT, "if (!TSFORS.verify(seed, recKey, recoverDigest(newRoot), sig)) revert BadSignature();",
     "TSFORS.verify(seed, recKey, recoverDigest(newRoot), sig);",
     "recovery without a valid signature"),
    (ACCOUNT, "_rootAndNonce = (uint256(root) & ~NONCE_MASK) | (uint256(nonce) + 1);",
     "_rootAndNonce = (uint256(root) & ~NONCE_MASK) | uint256(nonce);",
     "a recovery signature can be replayed"),
    (ACCOUNT, "_roll(digest(to, value, data, nextRoot), nextRoot, sig);\n"
              "        if (gasleft() < uint256(nextRoot) & GAS_FLOOR_MASK) revert InsufficientGas();",
     "_roll(digest(to, value, data, nextRoot), nextRoot, sig);\n"
     "        if (gasleft() < uint256(nextRoot) & NONCE_MASK) revert InsufficientGas();",
     "a call is refused for bits of the next key instead of its gas floor"),
    (ACCOUNT, "_roll(batchDigest(calls, nextRoot), nextRoot, sig);\n"
              "        if (gasleft() < uint256(nextRoot) & GAS_FLOOR_MASK) revert InsufficientGas();",
     "_roll(batchDigest(calls, nextRoot), nextRoot, sig);\n"
     "        if (gasleft() < uint256(nextRoot) & NONCE_MASK) revert InsufficientGas();",
     "a batch is refused for bits of the next key instead of its gas floor"),
    (ACCOUNT, "to, value, keccak256(data), nextRoot\n", "to, value, keccak256(data), bytes32(0)\n",
     "the next key is not covered by the signature"),
    (ACCOUNT, "address(this), _rootAndNonce & NONCE_MASK, to, value,", "address(this), uint256(0), to, value,",
     "the transaction number is not covered by the signature"),
    (ACCOUNT, "EXEC_TAG, block.chainid, address(this),", "EXEC_TAG, uint256(1), address(this),",
     "the chain is not covered by the signature"),
    (ACCOUNT, "RECOVER_TAG, block.chainid, address(this), _rootAndNonce & NONCE_MASK, newRoot",
     "RECOVER_TAG, block.chainid, address(this), uint256(0), newRoot",
     "the transaction number is not covered by a recovery signature"),
    (ACCOUNT, "keccak256(abi.encode(calls)),", "bytes32(0),",
     "the calls of a batch are not covered by the signature"),
    (ACCOUNT, "if (msg.sender != address(this)) revert OnlySelf();", "",
     "anyone can run a batch"),
    (ACCOUNT, "        if (!ok) revert BatchCallFailed(i);\n        }\n    }\n\n    /// @notice Skip the current hot tree",
     "        ok;\n        }\n    }\n\n    /// @notice Skip the current hot tree",
     "a batch is no longer all or nothing"),
    (ACCOUNT_4337, "if (!ok) return _payPrefundAndFail(missingAccountFunds);", "ok;",
     "validation succeeds on a rejected signature"),
    (ACCOUNT_4337, "        return SIG_VALIDATION_FAILED;\n    }\n\n    /// @notice Make the call",
     "        return 0;\n    }\n\n    /// @notice Make the call",
     "validation succeeds on a rejected signature, after paying"),
    (ACCOUNT_4337,
     "    function _payPrefundAndFail(uint256 missingAccountFunds) private returns (uint256) {\n        if (missingAccountFunds != 0) {",
     "    function _payPrefundAndFail(uint256 missingAccountFunds) private returns (uint256) {\n        if (false) {",
     "a rejected signature keeps the prefund, and a bundler cannot estimate the account"),
    (ACCOUNT_4337, "if (msg.sender != entryPoint()) revert OnlyEntryPoint();", "",
     "anyone can act as the EntryPoint"),
    (ACCOUNT_4337, "_tryRoll(userOpDigest(userOpHash, nextRoot), nextRoot, s[ROOT_FIELD:]);",
     "_tryRoll(userOpDigest(userOpHash, bytes32(0)), nextRoot, s[ROOT_FIELD:]);",
     "the next key of a user operation is not covered by the signature"),
]


def halmos():
    for d in ("out-formal", "cache-formal"):
        shutil.rmtree(d, ignore_errors=True)
    exe = [shutil.which("halmos")] if shutil.which("halmos") else [shutil.which("uvx") or "uvx", "halmos"]
    env = dict(os.environ, FOUNDRY_PROFILE="formal")
    r = subprocess.run(exe + ["--forge-build-out", "out-formal", "--solver-timeout-assertion", "60000"],
                       env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
    out = re.sub(r"\x1b\[[0-9;]*m", "", r.stdout + r.stderr)
    verdicts = [l for l in out.splitlines() if l.startswith("[")]
    summary = [l for l in out.splitlines() if l.startswith("Symbolic test result")]
    return verdicts, (summary[0] if summary else "no result:\n" + out[-2000:])


def main():
    if sys.argv[1:] != ["mutants"]:
        verdicts, summary = halmos()
        print("\n".join(verdicts))
        print(summary)
        return 0 if verdicts and all(v.startswith("[PASS]") for v in verdicts) else 1

    survived = 0
    for path, old, new, what in MUTANTS:
        src = open(path, encoding="utf-8").read()
        if src.count(old) != 1:
            print(f"STALE     {what}: the text to change was not found exactly once in {path}")
            survived += 1
            continue
        try:
            open(path, "w", encoding="utf-8", newline="\n").write(src.replace(old, new))
            verdicts, summary = halmos()
        finally:
            open(path, "w", encoding="utf-8", newline="\n").write(src)
        caught = [v.split("(")[0].replace("[FAIL] ", "") for v in verdicts if v.startswith("[FAIL]")]
        if caught:
            print(f"caught    {what}: {', '.join(caught)}")
        else:
            print(f"SURVIVED  {what}: {summary}")
            survived += 1
    print(f"{len(MUTANTS) - survived} of {len(MUTANTS)} mutants caught")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
