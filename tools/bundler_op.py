"""Send one user operation of a RollingAccount4337 through an ERC-4337 bundler.

    python tools/bundler_op.py <account> <hot wallet file>            ask the bundler for gas figures, sign nothing
    python tools/bundler_op.py <account> <hot wallet file> --send     sign with the wallet and submit

    BUNDLER   bundler endpoint, default: Pimlico's public endpoint for Sepolia (no key)
    RPC       node endpoint, default: a public Sepolia node

script/Demo4337.s.sol calls `handleOps` itself, which proves the account against the EntryPoint. This goes
the other way round: a bundler somebody else runs simulates the validation under its own rules (ERC-7562)
and decides whether to include the operation. The operation is an empty call from the account to itself.

Needs `cast` (Foundry) on the PATH and the release build of the signer. `--send` spends one one-time key
of the wallet's current tree. A wallet made for a chain must know the account first:
`signer wallet-bind <hot wallet file> <account>`, which script/Demo4337.s.sol does when it runs.
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SIGNER = os.path.join(ROOT, "signer", "target", "release", "signer" + (".exe" if os.name == "nt" else ""))
ENTRY_POINT = "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
BUNDLER = os.environ.get("BUNDLER", "https://public.pimlico.io/v2/11155111/rpc")
RPC = os.environ.get("RPC", "https://ethereum-sepolia-rpc.publicnode.com")
PACKED = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"
# Floors for the two limits the bundler cannot estimate from a placeholder signature: a signature that
# fails the digit-sum check is rejected before the chains are walked, so the simulation sees less work.
MIN_VERIFICATION_GAS, MIN_CALL_GAS = 200_000, 50_000


def rpc(url, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(url, body, {"content-type": "application/json", "user-agent": "python"})
    reply = json.load(urllib.request.urlopen(request, timeout=60))
    if "error" in reply:
        raise RuntimeError(f"{method}: {json.dumps(reply['error'])}")
    return reply["result"]


def run(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()


def cast_call(to, signature, *args):
    return run("cast", "call", to, signature, *args, "--rpc-url", RPC).split()


def word(value):
    return "0x" + format(value, "064x")


def main():
    args = [a for a in sys.argv[1:] if a != "--send"]
    if len(args) != 2:
        sys.exit(__doc__)
    account, wallet = args
    send = "--send" in sys.argv[1:]

    key, nonce = cast_call(account, "keyState()(bytes32,uint64)")[:2]
    nonce = int(nonce)
    info = dict(line.split(" ", 1) for line in run(SIGNER, "wallet-info", wallet).splitlines() if " " in line)
    sizes = {part[0]: int(part[1:]) for part in info["profile"].split("/")[1:]}
    signature_bytes = 4 + sizes["R"] + sizes["N"] * sizes["C"] + sizes["N"] * int(info["height"])
    next_root = run(SIGNER, "wallet-root", wallet, str(nonce + 1)).ljust(66, "0")
    print(f"account {account}: transaction number {nonce}, signature {signature_bytes} bytes")

    try:
        price = rpc(BUNDLER, "pimlico_getUserOperationGasPrice", [])["fast"]
        max_fee, tip = int(price["maxFeePerGas"], 16), int(price["maxPriorityFeePerGas"], 16)
    except Exception:
        tip = int(rpc(RPC, "eth_maxPriorityFeePerGas", []), 16)
        max_fee = 2 * int(rpc(RPC, "eth_gasPrice", []), 16) + tip

    op = {
        "sender": account,
        "nonce": hex(int(cast_call(ENTRY_POINT, "getNonce(address,uint192)(uint256)", account, "0")[0])),
        "callData": run("cast", "calldata", "executeFromEntryPoint(address,uint256,bytes)", account, "0", "0x"),
        "callGasLimit": hex(MIN_CALL_GAS),
        "verificationGasLimit": hex(MIN_VERIFICATION_GAS),
        "preVerificationGas": hex(100_000),
        "maxFeePerGas": hex(max_fee),
        "maxPriorityFeePerGas": hex(tip),
        "signature": next_root + "ab" * signature_bytes,
    }
    estimate = rpc(BUNDLER, "eth_estimateUserOperationGas", [op, ENTRY_POINT])
    print("the bundler's estimate:", {k: int(v, 16) for k, v in estimate.items() if isinstance(v, str)})
    op["preVerificationGas"] = hex(int(estimate["preVerificationGas"], 16))
    op["verificationGasLimit"] = hex(max(int(estimate["verificationGasLimit"], 16), MIN_VERIFICATION_GAS))
    op["callGasLimit"] = hex(max(int(estimate["callGasLimit"], 16), MIN_CALL_GAS))
    if not send:
        print("not signed, not sent: add --send")
        return

    limits = word(int(op["verificationGasLimit"], 16) << 128 | int(op["callGasLimit"], 16))
    fees = word(tip << 128 | max_fee)
    packed = (f"({account},{int(op['nonce'], 16)},0x,{op['callData']},{limits},"
              f"{int(op['preVerificationGas'], 16)},{fees},0x,0x)")
    op_hash = cast_call(ENTRY_POINT, f"getUserOpHash({PACKED})(bytes32)", packed)[0]
    digest = cast_call(account, "userOpDigest(bytes32,bytes32)(bytes32)", op_hash, next_root)[0]
    # The wallet is told where the signature is going: one made for another chain or account refuses.
    chain_id = str(int(rpc(RPC, "eth_chainId", []), 16))
    op["signature"] = next_root + run(SIGNER, "wallet-sign", wallet, str(nonce), digest, key, chain_id, account)[2:]

    print("submitted, operation hash:", rpc(BUNDLER, "eth_sendUserOperation", [op, ENTRY_POINT]))
    receipt = None
    for _ in range(60):
        time.sleep(5)
        receipt = rpc(BUNDLER, "eth_getUserOperationReceipt", [op_hash])
        if receipt:
            break
    if not receipt:
        sys.exit("no receipt after five minutes")
    inner = receipt["receipt"]
    print("included:", inner["transactionHash"], "block", int(inner["blockNumber"], 16))
    print("success:", receipt["success"], "| gas the operation was charged:", int(receipt["actualGasUsed"], 16),
          "| gas of the bundle transaction:", int(inner["gasUsed"], 16))
    key_after, nonce_after = cast_call(account, "keyState()(bytes32,uint64)")[:2]
    if int(nonce_after) != nonce + 1 or key_after != next_root:
        sys.exit("the key did not roll to the wallet's next root")
    print("the account's key is now the root of the wallet's next tree, transaction number", nonce_after)


if __name__ == "__main__":
    main()
