"""
The rolling account as the sender of EIP-8141 frame transactions whose
everyday signature is checked by a protocol verifier.

EIP-8141 defines no such verifier. This file runs on a copy of the
executable specification of the Bogota devnet (branch `devnets/bogota/3`,
commit 4e1f4b2) to which `tsxmss-protocol-verifier.patch`, next to this
file, was applied. The patch adds the scheme at two addresses, with hash
values of 16 bytes (`TSXMSS_VERIFIER`, 0x81a6, 4,500 gas) and of 20 bytes
(`TSXMSS160_VERIFIER`, 0x81a7, 5,900 gas). The tests measure what the
account would be charged if the scheme were built in, next to the same
call from a secp256k1 account and from an account on leanSPHINCS.

Which account and which verifier depends on the parameter set the fixture
was built with:

    l1     RollingAccountFramesOnly, the Yul account. The claim's key is
           the public key, `seed (16) || root (16)`, and the proof is the
           signature.
    s160   RollingAccountFrames, the Solidity account. The public key has
           40 bytes and a claim of this devnet holds 32, so the key is the
           hash the account already tests for with its contract verifier,
           and the proof is `seed (20) || signature`.

Environment:
    ROLLING_XMSS   path of the rolling-xmss checkout; it must hold
                   frames/native/fixture.json
                   (forge script script/NativeFixture.s.sol)
                   and a built signer (signer/target/release/signer)
"""

import json
import os
import subprocess
from pathlib import Path
from typing import Callable, List

import pytest
from execution_testing import (
    Account,
    Address,
    Alloc,
    Bytes,
    Conditional,
    Frame,
    FrameReceipt,
    LeanSphincsKey,
    Op,
    StateTestFiller,
    Transaction,
    TransactionException,
    TransactionReceipt,
)

from .spec import Spec, ref_spec_8141

REFERENCE_SPEC_GIT_PATH = ref_spec_8141.git_path
REFERENCE_SPEC_VERSION = ref_spec_8141.version

pytestmark = [
    pytest.mark.valid_from("Bogota"),
    # the Solidity account's code holds the address of FrameEnv, so it
    # sits at a fixed address
    pytest.mark.pre_alloc_mutable,
]

ROOT = Path(os.environ["ROLLING_XMSS"])
FIXTURE = json.loads(
    (ROOT / "frames" / "native" / "fixture.json").read_text()
)
SIGNER = str(ROOT / "signer" / "target" / "release" / "signer")

SET = FIXTURE["set"]
ACCOUNT = Address(0x00000000000000000000000000000000ACC08141)
FRAME_ENV = Address(FIXTURE["frameEnv"])
VERIFIER = Address(FIXTURE["verifier"])
HEIGHT = FIXTURE["height"]
ROLL_GAS = FIXTURE["rollGas"]
SEED = bytes.fromhex(FIXTURE["pubSeed"][2:])
CLAIM_KEY = bytes.fromhex(FIXTURE["claimKey"][2:])

SEED_IN_PROOF = SET == "s160"
"""
Whether the proof starts with the public seed. It does where the claim's
key is a hash of the public key and not the public key itself.
"""

VERIFIER_GAS = {"l1": 4_500, "s160": 5_900}[SET]
"""
What the patch charges for the verifier: 25.5 gas for each Keccak-f
permutation of a verification, 174 of them with 16-byte hash values and
229 with 20-byte ones, rounded up to a hundred. 25.5 is the rate at which
EIP-8141 prices leanSPHINCS.
"""

PROOF_GAS = 100 + VERIFIER_GAS
"""
Execution gas of the proof frame: the warm access of a protocol verifier,
100, and the verifier's cost. A proof frame is charged its limit in full,
and with one gas less the claim does not hold.
"""

VERIFY_GAS = 30_000
"""Execution gas limit of the VERIFY frame. What it does not use is not charged."""

INVALID = TransactionException.TYPE_6_INVALID_FRAME_EXECUTION

# What the specification charges, in gas. The receipts are checked against
# these numbers when the tests are filled.
BASELINES = {
    "secp256k1": 21_809,
    "leansphincs": 513_009,
}
GAS = {
    "l1": {"call": 57_292, "transfer": 63_292},
    "s160": {"call": 77_772, "transfer": 83_772},
}[SET]
FRAME_GAS = {
    "l1": {"verify": 2_892, "roll": 10_525},
    "s160": {"verify": 7_881, "roll": 10_933},
}[SET]


def signer(*args: str) -> bytes:
    """Run the Rust signer and return the bytes it prints as hex."""
    out = subprocess.run(
        [SIGNER, *args], check=True, capture_output=True, text=True
    ).stdout.strip()
    return bytes.fromhex(out.removeprefix("0x"))


def word(value: bytes) -> bytes:
    """Left-align a hash value in a 32-byte word."""
    return value.ljust(32, b"\x00")


def hot_root(tree: int) -> bytes:
    """Root of the everyday tree of transaction number `tree`."""
    return signer(
        "ts-root",
        FIXTURE["skSeed"],
        FIXTURE["pubSeed"],
        str(HEIGHT),
        str(tree),
    )


def sign(leaf: int, message: bytes) -> bytes:
    """A TS-XMSS signature of `message` by one-time key `leaf`."""
    return signer(
        "ts-sign",
        FIXTURE["skSeed"],
        FIXTURE["pubSeed"],
        str(HEIGHT),
        str(leaf),
        "0x" + message.hex(),
    )


def deploy(pre: Alloc) -> Address:
    """
    Put a funded account, at transaction number 0, in the state, and
    FrameEnv if the account calls it. The verifier is part of the protocol
    and has no code.
    """
    if FIXTURE["usesFrameEnv"]:
        pre.deploy_contract(code=FIXTURE["frameEnvCode"], address=FRAME_ENV)
    return pre.deploy_contract(
        code=FIXTURE["accountCode"],
        storage={0: FIXTURE["accountSlot0"]},
        balance=10**18,
        address=ACCOUNT,
    )


def sig_hash_of(tx: Transaction) -> bytes:
    """
    The canonical signature hash. It covers the length of each proof and
    not its bytes, so it is the same before and after the proof is filled.
    """
    return bytes(tx.rlp_signing_bytes().keccak256())


def everyday(
    account: Address,
    extra: List[Frame],
    *,
    leaf: int = 0,
    proof_gas: int = PROOF_GAS,
    seed: bytes = SEED,
    damage: Callable[[bytes], bytes] | None = None,
    **tx_fields,
) -> Transaction:
    """
    An everyday transaction: the proof, VERIFY, the roll to the next key,
    then the calls. The signature is over the signature hash itself, which
    the zero message of the proof frame stands for.
    """
    prefix = seed if SEED_IN_PROOF else b""

    def build(signature: bytes) -> Transaction:
        frames = [
            Frame(
                mode=Spec.MODE_PROOF,
                target=VERIFIER,
                data=Bytes(CLAIM_KEY + bytes(32) + prefix + signature),
                gas_limit=proof_gas,
                state_gas_limit=0,
            ),
            Frame(
                mode=Spec.MODE_VERIFY,
                flags=Spec.APPROVE_EXECUTION_AND_PAYMENT,
                data=FIXTURE["validateFrame"],
                gas_limit=VERIFY_GAS,
                state_gas_limit=0,
            ),
            Frame(
                mode=Spec.MODE_SENDER,
                data=Bytes(
                    bytes.fromhex(FIXTURE["rollSelector"][2:])
                    + word(hot_root(1))
                ),
                gas_limit=ROLL_GAS,
                state_gas_limit=0,
            ),
            *[frame.model_copy() for frame in extra],
        ]
        return Transaction(sender=account, nonce=1, frames=frames, **tx_fields)

    length = len(sign(0, b"\x11" * 32))
    signature = sign(leaf, sig_hash_of(build(bytes(length))))
    if damage is not None:
        signature = damage(signature)
    return build(signature)


def receipts(*statuses: int, gas: int | None = None) -> TransactionReceipt:
    """
    The expected receipt of an everyday transaction: how each frame ends,
    the gas of the proof, VERIFY and roll frames, and of the whole.
    """
    frame_gas = [PROOF_GAS, FRAME_GAS["verify"], FRAME_GAS["roll"], None]
    return TransactionReceipt(
        payer=ACCOUNT,
        cumulative_gas_used=gas,
        frame_receipts=[
            FrameReceipt(status=status, gas_used=used)
            for status, used in zip(statuses, frame_gas, strict=True)
        ],
    )


def rolled(next_root: bytes, number: int) -> int:
    """The account's slot 0 after a roll: the key, and the transaction number below it."""
    return int.from_bytes(word(next_root), "big") | number


OK = Spec.STATUS_SUCCESS


def test_call(state_test: StateTestFiller, pre: Alloc) -> None:
    """
    The smallest useful transaction: the proof, validation, the roll, and
    one call to a contract that does nothing. Its gas is the cost of the
    account on a built-in verifier.
    """
    account = deploy(pre)
    target = pre.deploy_contract(code="0x00")

    tx = everyday(
        account,
        [Frame(mode=Spec.MODE_SENDER, target=target)],
        expected_receipt=receipts(OK, OK, OK, OK, gas=GAS["call"]),
    )

    state_test(
        pre=pre,
        tx=tx,
        post={account: Account(nonce=2, storage={0: rolled(hot_root(1), 1)})},
    )


def test_transfer(state_test: StateTestFiller, pre: Alloc) -> None:
    """The same with an ETH transfer in the place of the call."""
    account = deploy(pre)
    recipient = pre.fund_eoa(amount=1)
    value = 10**17

    tx = everyday(
        account,
        [Frame(mode=Spec.MODE_SENDER, target=recipient, value=value)],
        expected_receipt=receipts(OK, OK, OK, OK, gas=GAS["transfer"]),
    )

    state_test(
        pre=pre,
        tx=tx,
        post={
            account: Account(nonce=2, storage={0: rolled(hot_root(1), 1)}),
            recipient: Account(balance=1 + value),
        },
    )


def flip_last_byte(signature: bytes) -> bytes:
    """Change one bit of the authentication path."""
    return signature[:-1] + bytes([signature[-1] ^ 1])


def flip_chain_value(signature: bytes) -> bytes:
    """Change one bit of a chain value in the middle of the signature."""
    at = len(signature) // 2
    return signature[:at] + bytes([signature[at] ^ 1]) + signature[at + 1 :]


INVALID_CASES = ["path", "chain_value", "second_leaf_of_another_message", "gas"]
if SEED_IN_PROOF:
    INVALID_CASES.append("seed")


@pytest.mark.parametrize("case", INVALID_CASES)
@pytest.mark.exception_test
def test_invalid(state_test: StateTestFiller, pre: Alloc, case: str) -> None:
    """
    What must not go through: a damaged signature, a signature of
    something else, a proof frame one gas short of the verifier's cost
    and, where the proof carries the seed, another seed. In each the claim
    does not hold, the account does not approve and the transaction is
    invalid.
    """
    account = deploy(pre)
    target = pre.deploy_contract(code="0x00")
    extra = [Frame(mode=Spec.MODE_SENDER, target=target)]

    if case == "path":
        tx = everyday(account, extra, damage=flip_last_byte, error=INVALID)
    elif case == "chain_value":
        tx = everyday(account, extra, damage=flip_chain_value, error=INVALID)
    elif case == "second_leaf_of_another_message":
        other = sign(1, b"\x22" * 32)
        tx = everyday(account, extra, damage=lambda _: other, error=INVALID)
    elif case == "gas":
        tx = everyday(account, extra, proof_gas=PROOF_GAS - 1, error=INVALID)
    else:
        other_seed = SEED[:-1] + bytes([SEED[-1] ^ 1])
        tx = everyday(account, extra, seed=other_seed, error=INVALID)

    state_test(pre=pre, tx=tx, post={})


def test_second_leaf(state_test: StateTestFiller, pre: Alloc) -> None:
    """
    Any of the four leaves of the tree in force signs: a replacement of a
    pending transaction uses the next one.
    """
    account = deploy(pre)
    target = pre.deploy_contract(code="0x00")

    tx = everyday(
        account,
        [Frame(mode=Spec.MODE_SENDER, target=target)],
        leaf=3,
        expected_receipt=receipts(OK, OK, OK, OK, gas=GAS["call"]),
    )

    state_test(
        pre=pre,
        tx=tx,
        post={account: Account(nonce=2, storage={0: rolled(hot_root(1), 1)})},
    )


def test_baseline_secp256k1(state_test: StateTestFiller, pre: Alloc) -> None:
    """
    For comparison: the same call from an account without code, which the
    protocol authenticates by its secp256k1 key.
    """
    sender = pre.fund_eoa()
    target = pre.deploy_contract(code="0x00")

    tx = Transaction(
        sender=sender,
        frames=[Frame.verify(), Frame.sender(target=target)],
        expected_receipt=TransactionReceipt(
            cumulative_gas_used=BASELINES["secp256k1"]
        ),
    )

    state_test(pre=pre, tx=tx, post={sender: Account(nonce=1)})


def test_baseline_leansphincs(state_test: StateTestFiller, pre: Alloc) -> None:
    """
    For comparison: the same call from an account that accepts one
    leanSPHINCS key, checked by the protocol's own verifier. The account's
    code is one claim test and an approval.
    """
    owner = LeanSphincsKey(b"\x11" * 32)
    sender = pre.deploy_contract(
        code=Conditional(
            condition=Op.HASCLAIM(
                Spec.LEANSPHINCS_VERIFIER,
                int.from_bytes(bytes(owner), "big"),
                Op.TXPARAM(Spec.TXPARAM_SIG_HASH),
            ),
            if_true=Op.APPROVE(0, 0, Spec.APPROVE_EXECUTION_AND_PAYMENT),
            if_false=Op.REVERT(0, 0),
        ),
        balance=10**18,
    )
    target = pre.deploy_contract(code="0x00")

    tx = Transaction(
        sender=sender,
        nonce=1,
        frames=[Frame.proof(owner), Frame.verify(), Frame.sender(target=target)],
        expected_receipt=TransactionReceipt(
            cumulative_gas_used=BASELINES["leansphincs"]
        ),
    )

    state_test(pre=pre, tx=tx, post={sender: Account(nonce=2)})
