"""
The rolling one-time key as a key type of the Keystore of EIP-8571, with
the key in force kept by the authenticator, run on the executable
specification of the Bogota devnet.

test_rolling_key_keystore.py, next to this file, keeps every key as a row
of the Keystore, and a new row is a new storage slot. Here the account has
one row that never changes, and RollingSlotAuthenticator
(frames/keystore/RollingSlotAuthenticator.yul) keeps the key in force in
one word of its own storage, which a transaction replaces in place.

The account is the same KeystoreWallet and the Keystore is the reference
implementation of the EIP, unchanged (src/keystore/Keystore.sol). No
transaction here writes to it.

This file belongs to the rolling-xmss repository. It is copied into
`tests/bogota/eip8141_frame_transactions/` of ethereum/execution-specs
(branch `devnets/bogota/3`) and filled there, see frames/README.md.

Environment:
    ROLLING_XMSS   path of the rolling-xmss checkout; it must hold
                   frames/fixture.json (forge script script/FramesFixture.s.sol),
                   frames/keystore/fixture.json
                   (forge script script/KeystoreFixture.s.sol)
                   and a built signer (signer/target/release/signer)
"""

import json
import os
import subprocess
from pathlib import Path
from typing import Callable, Dict, List

import pytest
from execution_testing import (
    Account,
    Address,
    Alloc,
    Bytes,
    Frame,
    FrameReceipt,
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
    # the code of the authenticator and of the wallet holds the addresses
    # of the verifier and the Keystore, so all of them sit at fixed addresses
    pytest.mark.pre_alloc_mutable,
]

ROOT = Path(os.environ["ROLLING_XMSS"])
KEYS = json.loads((ROOT / "frames" / "fixture.json").read_text())
FIXTURE = json.loads((ROOT / "frames" / "keystore" / "fixture.json").read_text())
SIGNER = str(ROOT / "signer" / "target" / "release" / "signer")

ACCOUNT = Address(0x00000000000000000000000000000000ACC08571)
KEYSTORE = Address(FIXTURE["keystore"])
AUTHENTICATOR = Address(FIXTURE["slotAuthenticator"])
HOT_VERIFIER = Address(KEYS["hotVerifier"])
HEIGHT = KEYS["height"]
SEED = bytes.fromhex(KEYS["pubSeed"][2:])

MODE_ASSERT = 4
"""The `ASSERT` frame mode of EIP-7906."""

HOT_PROOF_GAS = 29_500
"""Execution gas of the proof frame, as in test_rolling_account_frames.py."""

VERIFY_GAS = 40_000
"""Execution gas limit of the VERIFY frame. What it does not use is not charged."""

ROLL_GAS = 50_000
"""
Execution gas the authenticator asks of the frame that replaces the key,
several times what it uses. The account's own roll frame is asked the same.
"""

INVALID = TransactionException.TYPE_6_INVALID_FRAME_EXECUTION
OK = Spec.STATUS_SUCCESS
FAILED = Spec.STATUS_FAILURE

# What the specification charges, in gas. The receipts are checked against
# these numbers when the tests are filled, and tools/check_figures.py holds
# the documents to them.
GAS: Dict[str, int] = {
    "call": 83_800,
    "transfer": 89_800,
    "failed_call": 83_804,
}
FRAME_GAS_USED: Dict[str, int] = {
    "verify": 13_181,
    "roll": 12_155,
}


def signer(*args: str) -> bytes:
    """Run the Rust signer and return the bytes it prints as hex."""
    out = subprocess.run(
        [SIGNER, *args], check=True, capture_output=True, text=True
    ).stdout.strip()
    return bytes.fromhex(out.removeprefix("0x"))


def word(value: bytes) -> bytes:
    """Left-align a hash value in a 32-byte word."""
    return value.ljust(32, b"\x00")


def keccak(data: bytes) -> bytes:
    """keccak256."""
    return bytes(Bytes(data).keccak256())


def uint(value: int) -> bytes:
    """A 32-byte big-endian word."""
    return value.to_bytes(32, "big")


def hot_root(tree: int) -> bytes:
    """Root of the tree of one-time keys number `tree`, N bytes."""
    return signer(
        "ts-root", KEYS["skSeed"], KEYS["pubSeed"], str(HEIGHT), str(tree)
    )


def key_of(tree: int) -> bytes:
    """
    The key of one tree: FrameClaims.hotKey, the claim key the proof
    verifier takes. It is the word the authenticator keeps.
    """
    return keccak(word(SEED) + word(hot_root(tree)) + uint(HEIGHT) + uint(tree))


ROW_ID = keccak(b"rolling-xmss: the everyday key")
"""
The id of the account's one row. It names the chain of one-time keys and
never changes; the account chooses it.
"""


def counts_slot(account: Address) -> int:
    """Where the Keystore keeps the row counts of `account` (EIP-8571, Storage)."""
    return int.from_bytes(keccak(uint(int(account.hex(), 16)) + uint(0)), "big")


def row_slot(account: Address, row: bytes) -> int:
    """Where the Keystore keeps the row of `account` under the id `row`."""
    inner = keccak(row + uint(2))
    return int.from_bytes(keccak(uint(int(account.hex(), 16)) + inner), "big")


def key_slot(account: Address, row: bytes) -> int:
    """Where the authenticator keeps the key of `account` under the id `row`."""
    return int.from_bytes(keccak(uint(int(account.hex(), 16)) + row), "big")


ONE_FULL_KEY = (1 << 128) | 1
"""The counts of an account with one row, a full key."""

ROW = int(AUTHENTICATOR.hex(), 16)
"""A row with a zero config: the authenticator in the low 20 bytes."""


def deploy(pre: Alloc, *, row: bool = True) -> Address:
    """
    Put the proof verifier, the Keystore with the one row of the account,
    the authenticator with the key of tree 0 and a funded wallet in the
    state. Without `row` the Keystore has no row of the account.
    """
    pre.deploy_contract(code=KEYS["hotVerifierCode"], address=HOT_VERIFIER)
    pre.deploy_contract(
        code=FIXTURE["slotAuthenticatorCode"],
        address=AUTHENTICATOR,
        storage={key_slot(ACCOUNT, ROW_ID): int.from_bytes(key_of(0), "big")},
    )
    pre.deploy_contract(
        code=FIXTURE["keystoreCode"],
        address=KEYSTORE,
        storage=(
            {counts_slot(ACCOUNT): ONE_FULL_KEY, row_slot(ACCOUNT, ROW_ID): ROW}
            if row
            else {}
        ),
    )
    return pre.deploy_contract(
        code=FIXTURE["walletCode"], balance=10**18, address=ACCOUNT
    )


def rolled() -> Dict[Address, Account]:
    """
    After the key has rolled: the authenticator holds the key of tree 1,
    and the Keystore is as it was.
    """
    return {
        AUTHENTICATOR: Account(
            storage={key_slot(ACCOUNT, ROW_ID): int.from_bytes(key_of(1), "big")}
        ),
        KEYSTORE: Account(
            storage={
                counts_slot(ACCOUNT): ONE_FULL_KEY,
                row_slot(ACCOUNT, ROW_ID): ROW,
            }
        ),
    }


def sig_hash_of(tx: Transaction) -> bytes:
    """
    The canonical signature hash. It covers the length of each proof and
    not its bytes, so it is the same before and after the proof is filled.
    """
    return bytes(tx.rlp_signing_bytes().keccak256())


def signer_hot(leaf: int, digest: str) -> bytes:
    """A TS-XMSS signature of `digest` by one-time key `leaf`."""
    return signer(
        "ts-sign", KEYS["skSeed"], KEYS["pubSeed"], str(HEIGHT), str(leaf), digest
    )


def roll(row: bytes, key: bytes) -> Bytes:
    """Calldata of RollingSlotAuthenticator.roll."""
    return Bytes(bytes.fromhex(FIXTURE["rollSelector"][2:]) + row + key)


def everyday(
    account: Address,
    extra: List[Frame],
    *,
    leaf: int = 0,
    tree: int = 0,
    change: Callable[[List[Frame]], None] | None = None,
    **tx_fields,
) -> Transaction:
    """
    A transaction of the account: the proof, VERIFY with the authenticator
    and the id of the row, the frame that replaces the key, then the calls.
    `change` edits the frames before they are signed.
    """
    public = SEED + hot_root(tree)

    def build(proof: bytes) -> Transaction:
        frames = [
            Frame(
                mode=Spec.MODE_PROOF,
                target=HOT_VERIFIER,
                data=Bytes(key_of(tree) + bytes(32) + proof),
                gas_limit=HOT_PROOF_GAS,
                state_gas_limit=0,
            ),
            Frame(
                mode=Spec.MODE_VERIFY,
                flags=Spec.APPROVE_EXECUTION_AND_PAYMENT,
                data=Bytes(bytes.fromhex(AUTHENTICATOR.hex()[2:]) + ROW_ID),
                gas_limit=VERIFY_GAS,
                state_gas_limit=0,
            ),
            Frame(
                mode=Spec.MODE_SENDER,
                target=AUTHENTICATOR,
                data=roll(ROW_ID, key_of(tree + 1)),
                gas_limit=ROLL_GAS,
                state_gas_limit=0,
            ),
            *[frame.model_copy() for frame in extra],
        ]
        if change is not None:
            change(frames)
        return Transaction(sender=account, nonce=1, frames=frames, **tx_fields)

    length = len(signer_hot(0, "0x" + "11" * 32))
    digest = "0x" + keccak(
        bytes.fromhex(KEYS["frameTag"][2:]) + sig_hash_of(build(public + bytes(length)))
    ).hex()
    return build(public + signer_hot(leaf, digest))


def receipts(*statuses: int, gas: int | None = None) -> TransactionReceipt:
    """
    The expected receipt of a transaction with one call after the key
    change: how each frame ends, the gas of the whole transaction, and the
    gas of the proof, the validation and the frame that replaces the key.
    """
    frame_gas = [
        (HOT_PROOF_GAS, 0),
        (FRAME_GAS_USED["verify"], 0),
        (FRAME_GAS_USED["roll"], 0),
        (None, None),
    ]
    return TransactionReceipt(
        payer=ACCOUNT,
        cumulative_gas_used=gas,
        frame_receipts=[
            FrameReceipt(status=status, gas_used=used, state_gas_used=state)
            for status, (used, state) in zip(statuses, frame_gas, strict=True)
        ],
    )


def test_call(state_test: StateTestFiller, pre: Alloc) -> None:
    """
    The smallest useful transaction: the proof, validation through the
    Keystore, the frame that replaces the key, and one call to a contract
    that does nothing. Its gas is the cost of the key type.
    """
    account = deploy(pre)
    target = pre.deploy_contract(code="0x00")

    tx = everyday(
        account,
        [Frame(mode=Spec.MODE_SENDER, target=target)],
        expected_receipt=receipts(OK, OK, OK, OK, gas=GAS["call"]),
    )

    state_test(pre=pre, tx=tx, post={account: Account(nonce=2), **rolled()})


def test_transfer(state_test: StateTestFiller, pre: Alloc) -> None:
    """The same with an ETH transfer in place of the call."""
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
            account: Account(nonce=2),
            recipient: Account(balance=1 + value),
            **rolled(),
        },
    )


def test_failed_call_still_rolls(state_test: StateTestFiller, pre: Alloc) -> None:
    """
    The call after the key change fails. The transaction stays valid and
    the key that signed is replaced: the signature is public, so the key
    must not stay in force.
    """
    account = deploy(pre)
    reverter = pre.deploy_contract(code="0x5f5ffd")  # PUSH0 PUSH0 REVERT

    tx = everyday(
        account,
        [Frame(mode=Spec.MODE_SENDER, target=reverter)],
        expected_receipt=receipts(OK, OK, OK, FAILED, gas=GAS["failed_call"]),
    )

    state_test(pre=pre, tx=tx, post={account: Account(nonce=2), **rolled()})


@pytest.mark.exception_test
@pytest.mark.parametrize(
    "case",
    [
        "bad_signature",
        "key_not_in_force",
        "claim_under_another_verifier",
        "another_authenticator_named",
        "another_id_named",
        "no_row_in_the_keystore",
        "no_roll",
        "roll_of_another_id",
        "roll_to_the_same_key",
        "roll_to_zero",
        "roll_with_a_longer_call",
        "roll_in_atomic_batch",
        "roll_with_little_gas",
        "roll_with_value",
        "roll_aimed_elsewhere",
        "roll_after_a_call",
        "assert_frame",
    ],
)
def test_invalid(state_test: StateTestFiller, pre: Alloc, case: str) -> None:
    """
    Transactions the authenticator must not answer for, which makes them
    invalid: nothing is charged and the key stays.

    From `no_roll` on, each is a transaction whose signature is good and
    whose key change would not be certain to take effect.
    """
    account = deploy(pre, row=case != "no_row_in_the_keystore")
    recipient = pre.fund_eoa(amount=1)
    other = pre.deploy_contract(code="0x00")
    transfer = Frame(mode=Spec.MODE_SENDER, target=recipient, value=1)
    extra = [transfer]
    leaf = 0
    tree = 0
    change = None

    if case == "key_not_in_force":
        # a proof that holds, by a key of tree 1, while the key in force is that of tree 0
        leaf = 4
        tree = 1
    elif case == "claim_under_another_verifier":
        # the key in force, "proved" by a verifier that accepts everything
        def change(frames: List[Frame]) -> None:
            frames[0].target = other
    elif case == "another_authenticator_named":
        # a contract that answers with the right id is not the one the row names
        answers = pre.deploy_contract(
            code=bytes.fromhex("7f") + ROW_ID + bytes.fromhex("5f5260205ff3")
        )

        def change(frames: List[Frame]) -> None:
            frames[1].data = Bytes(bytes.fromhex(answers.hex()[2:]) + ROW_ID)
    elif case == "another_id_named":
        # an id under which the account has neither a row nor a key
        def change(frames: List[Frame]) -> None:
            frames[1].data = Bytes(bytes.fromhex(AUTHENTICATOR.hex()[2:]) + key_of(0))
            frames[2].data = roll(key_of(0), key_of(1))
    elif case == "no_roll":

        def change(frames: List[Frame]) -> None:
            del frames[2]
    elif case == "roll_of_another_id":

        def change(frames: List[Frame]) -> None:
            frames[2].data = roll(key_of(0), key_of(1))
    elif case == "roll_to_the_same_key":

        def change(frames: List[Frame]) -> None:
            frames[2].data = roll(ROW_ID, key_of(0))
    elif case == "roll_to_zero":

        def change(frames: List[Frame]) -> None:
            frames[2].data = roll(ROW_ID, bytes(32))
    elif case == "roll_with_a_longer_call":
        # the contract refuses calldata of another length, so the frame would revert
        def change(frames: List[Frame]) -> None:
            frames[2].data = Bytes(bytes(roll(ROW_ID, key_of(1))) + bytes(1))
    elif case == "roll_in_atomic_batch":

        def change(frames: List[Frame]) -> None:
            frames[2].flags = Spec.ATOMIC_BATCH_FLAG
    elif case == "roll_with_little_gas":

        def change(frames: List[Frame]) -> None:
            frames[2].gas_limit = ROLL_GAS - 1
    elif case == "roll_with_value":

        def change(frames: List[Frame]) -> None:
            frames[2].value = 1
    elif case == "roll_aimed_elsewhere":

        def change(frames: List[Frame]) -> None:
            frames[2].target = other
    elif case == "roll_after_a_call":

        def change(frames: List[Frame]) -> None:
            frames[2], frames[3] = frames[3], frames[2]
    elif case == "assert_frame":
        # an assertion that holds today; one that fails would undo the key change
        extra = [transfer, Frame(mode=MODE_ASSERT, target=other)]

    tx = everyday(
        account, extra, leaf=leaf, tree=tree, change=change, error=INVALID
    )
    if case == "bad_signature":
        raw = bytearray(tx.frames[0].data)
        raw[64 + len(SEED) + len(hot_root(0)) + 40] ^= 1
        tx.frames[0].data = Bytes(bytes(raw))

    state_test(pre=pre, tx=tx, post={})
