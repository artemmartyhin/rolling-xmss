"""
The rolling one-time key as a key type of the Keystore of EIP-8571, run on
the executable specification of the Bogota devnet.

The account is KeystoreWallet (frames/keystore/KeystoreWallet.yul): it
asks the Keystore which of its keys signed the transaction and approves.
It has no code about one-time keys. The key in force is a row of the
account in the Keystore, and RollingKeyAuthenticator
(frames/keystore/RollingKeyAuthenticator.yul) answers for it only in a
transaction that also replaces that row with the row of the next key.

The Keystore is the reference implementation of the EIP, unchanged
(src/keystore/Keystore.sol).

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
AUTHENTICATOR = Address(FIXTURE["authenticator"])
HOT_VERIFIER = Address(KEYS["hotVerifier"])
HEIGHT = KEYS["height"]
SEED = bytes.fromhex(KEYS["pubSeed"][2:])

MODE_ASSERT = 4
"""The `ASSERT` frame mode of EIP-7906."""

HOT_PROOF_GAS = 29_500
"""Execution gas of the proof frame, as in test_rolling_account_frames.py."""

VERIFY_GAS = 40_000
"""Execution gas limit of the VERIFY frame. What it does not use is not charged."""

FRAME_GAS = 100_000
"""
Execution gas the authenticator asks of each of the two Keystore frames,
several times what they use.
"""

ROW_STATE_GAS = 97_920
"""
State gas of one new storage slot at this commit of the specification, 64
bytes at 1,530 gas each: what the row of the next key is charged. The
authenticator asks the frame that adds the row for at least this much.
"""

INVALID = TransactionException.TYPE_6_INVALID_FRAME_EXECUTION
OK = Spec.STATUS_SUCCESS
FAILED = Spec.STATUS_FAILURE

# What the specification charges, in gas. The receipts are checked against
# these numbers when the tests are filled, and tools/check_figures.py holds
# the documents to them.
GAS: Dict[str, int] = {
    "call": 189_537,
    "transfer": 195_537,
    "failed_call": 189_541,
}
FRAME_GAS_USED: Dict[str, int] = {
    "verify": 11_297,
    "add": 28_310,
    "remove": 14_319,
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


def key_id(tree: int) -> bytes:
    """
    The id of the row of one tree: FrameClaims.hotKey, the claim key the
    proof verifier takes.
    """
    return keccak(word(SEED) + word(hot_root(tree)) + uint(HEIGHT) + uint(tree))


def counts_slot(account: Address) -> int:
    """Where the Keystore keeps the row counts of `account` (EIP-8571, Storage)."""
    return int.from_bytes(keccak(uint(int(account.hex(), 16)) + uint(0)), "big")


def row_slot(account: Address, row: bytes) -> int:
    """Where the Keystore keeps the row of `account` under the id `row`."""
    inner = keccak(row + uint(2))
    return int.from_bytes(keccak(uint(int(account.hex(), 16)) + inner), "big")


ONE_FULL_KEY = (1 << 128) | 1
"""The counts of an account with one row, a full key."""

ROW = int(AUTHENTICATOR.hex(), 16)
"""A row with a zero config: the authenticator in the low 20 bytes."""


def deploy(pre: Alloc) -> Address:
    """
    Put the proof verifier, the Keystore with one row of the account, the
    authenticator and a funded wallet in the state.
    """
    pre.deploy_contract(code=KEYS["hotVerifierCode"], address=HOT_VERIFIER)
    pre.deploy_contract(code=FIXTURE["authenticatorCode"], address=AUTHENTICATOR)
    pre.deploy_contract(
        code=FIXTURE["keystoreCode"],
        address=KEYSTORE,
        storage={
            counts_slot(ACCOUNT): ONE_FULL_KEY,
            row_slot(ACCOUNT, key_id(0)): ROW,
        },
    )
    return pre.deploy_contract(
        code=FIXTURE["walletCode"], balance=10**18, address=ACCOUNT
    )


def rolled() -> Account:
    """The Keystore after the key has rolled: the row of tree 1 and no other."""
    return Account(
        storage={
            counts_slot(ACCOUNT): ONE_FULL_KEY,
            row_slot(ACCOUNT, key_id(0)): 0,
            row_slot(ACCOUNT, key_id(1)): ROW,
        }
    )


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


def add_signer(row: bytes, config: int = 0, authenticator: int = ROW) -> Bytes:
    """Calldata of Keystore.addSigner."""
    return Bytes(
        bytes.fromhex(FIXTURE["addSignerSelector"][2:])
        + row
        + config.to_bytes(12, "big").ljust(32, b"\x00")
        + uint(authenticator)
    )


def remove_signer(row: bytes) -> Bytes:
    """Calldata of Keystore.removeSigner."""
    return Bytes(bytes.fromhex(FIXTURE["removeSignerSelector"][2:]) + row)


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
    and the id of the key, the two Keystore frames that replace the row,
    then the calls. `change` edits the frames before they are signed.
    """
    public = SEED + hot_root(tree)

    def build(proof: bytes) -> Transaction:
        frames = [
            Frame(
                mode=Spec.MODE_PROOF,
                target=HOT_VERIFIER,
                data=Bytes(key_id(tree) + bytes(32) + proof),
                gas_limit=HOT_PROOF_GAS,
                state_gas_limit=0,
            ),
            Frame(
                mode=Spec.MODE_VERIFY,
                flags=Spec.APPROVE_EXECUTION_AND_PAYMENT,
                data=Bytes(bytes.fromhex(AUTHENTICATOR.hex()[2:]) + key_id(tree)),
                gas_limit=VERIFY_GAS,
                state_gas_limit=0,
            ),
            Frame(
                mode=Spec.MODE_SENDER,
                target=KEYSTORE,
                data=add_signer(key_id(tree + 1)),
                gas_limit=FRAME_GAS,
                state_gas_limit=ROW_STATE_GAS,
            ),
            Frame(
                mode=Spec.MODE_SENDER,
                target=KEYSTORE,
                data=remove_signer(key_id(tree)),
                gas_limit=FRAME_GAS,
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
    gas of the proof, the validation and the two Keystore frames.
    """
    frame_gas = [
        (HOT_PROOF_GAS, 0),
        (FRAME_GAS_USED["verify"], 0),
        (FRAME_GAS_USED["add"], ROW_STATE_GAS),
        (FRAME_GAS_USED["remove"], 0),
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
    Keystore, the two frames that replace the row, and one call to a
    contract that does nothing. Its gas is the cost of the key type.
    """
    account = deploy(pre)
    target = pre.deploy_contract(code="0x00")

    tx = everyday(
        account,
        [Frame(mode=Spec.MODE_SENDER, target=target)],
        expected_receipt=receipts(OK, OK, OK, OK, OK, gas=GAS["call"]),
    )

    state_test(
        pre=pre, tx=tx, post={account: Account(nonce=2), KEYSTORE: rolled()}
    )


def test_transfer(state_test: StateTestFiller, pre: Alloc) -> None:
    """The same with an ETH transfer in place of the call."""
    account = deploy(pre)
    recipient = pre.fund_eoa(amount=1)
    value = 10**17

    tx = everyday(
        account,
        [Frame(mode=Spec.MODE_SENDER, target=recipient, value=value)],
        expected_receipt=receipts(OK, OK, OK, OK, OK, gas=GAS["transfer"]),
    )

    state_test(
        pre=pre,
        tx=tx,
        post={
            account: Account(nonce=2),
            recipient: Account(balance=1 + value),
            KEYSTORE: rolled(),
        },
    )


def test_failed_call_still_rolls(state_test: StateTestFiller, pre: Alloc) -> None:
    """
    The call after the key change fails. The transaction stays valid and
    the row that signed is gone: the signature is public, so the key must
    not stay in force.
    """
    account = deploy(pre)
    reverter = pre.deploy_contract(code="0x5f5ffd")  # PUSH0 PUSH0 REVERT

    tx = everyday(
        account,
        [Frame(mode=Spec.MODE_SENDER, target=reverter)],
        expected_receipt=receipts(OK, OK, OK, OK, FAILED, gas=GAS["failed_call"]),
    )

    state_test(
        pre=pre, tx=tx, post={account: Account(nonce=2), KEYSTORE: rolled()}
    )


@pytest.mark.exception_test
@pytest.mark.parametrize(
    "case",
    [
        "bad_signature",
        "key_without_a_row",
        "claim_under_another_verifier",
        "another_authenticator_named",
        "no_key_change",
        "no_removal",
        "removal_of_another_row",
        "removal_before_addition",
        "same_id_added",
        "zero_id_added",
        "limited_key_added",
        "malformed_authenticator_added",
        "addition_in_atomic_batch",
        "removal_in_atomic_batch",
        "addition_with_little_gas",
        "addition_with_little_state_gas",
        "removal_with_little_gas",
        "addition_with_value",
        "removal_with_value",
        "addition_aimed_elsewhere",
        "removal_aimed_elsewhere",
        "assert_frame",
    ],
)
def test_invalid(state_test: StateTestFiller, pre: Alloc, case: str) -> None:
    """
    Transactions the authenticator must not answer for, which makes them
    invalid: nothing is charged and the row stays.

    From `no_key_change` on, each is a transaction whose signature is good
    and whose key change would not be certain to take effect.
    """
    account = deploy(pre)
    recipient = pre.fund_eoa(amount=1)
    other = pre.deploy_contract(code="0x00")
    transfer = Frame(mode=Spec.MODE_SENDER, target=recipient, value=1)
    extra = [transfer]
    leaf = 0
    tree = 0
    change = None

    if case == "key_without_a_row":
        # a proof that holds, by a key of tree 1, while the row is that of tree 0
        leaf = 4
        tree = 1
    elif case == "claim_under_another_verifier":
        # the key in force, "proved" by a verifier that accepts everything
        def change(frames: List[Frame]) -> None:
            frames[0].target = other
    elif case == "another_authenticator_named":
        # a contract that answers with the right id is not the one the row names
        answers = pre.deploy_contract(
            code=bytes.fromhex("7f") + key_id(0) + bytes.fromhex("5f5260205ff3")
        )

        def change(frames: List[Frame]) -> None:
            frames[1].data = Bytes(bytes.fromhex(answers.hex()[2:]) + key_id(0))
    elif case == "no_key_change":

        def change(frames: List[Frame]) -> None:
            del frames[2:4]
    elif case == "no_removal":

        def change(frames: List[Frame]) -> None:
            del frames[3]
    elif case == "removal_of_another_row":

        def change(frames: List[Frame]) -> None:
            frames[3].data = remove_signer(key_id(1))
    elif case == "removal_before_addition":

        def change(frames: List[Frame]) -> None:
            frames[2], frames[3] = frames[3], frames[2]
    elif case == "same_id_added":

        def change(frames: List[Frame]) -> None:
            frames[2].data = add_signer(key_id(0))
    elif case == "zero_id_added":

        def change(frames: List[Frame]) -> None:
            frames[2].data = add_signer(bytes(32))
    elif case == "limited_key_added":
        # a row with a nonzero config is not a full key, so the removal would fail
        def change(frames: List[Frame]) -> None:
            frames[2].data = add_signer(key_id(1), config=1)
    elif case == "malformed_authenticator_added":
        # an address with a byte above its 20: the Keystore's decoder reverts
        def change(frames: List[Frame]) -> None:
            frames[2].data = add_signer(key_id(1), authenticator=ROW | (1 << 160))
    elif case == "addition_in_atomic_batch":

        def change(frames: List[Frame]) -> None:
            frames[2].flags = Spec.ATOMIC_BATCH_FLAG
    elif case == "removal_in_atomic_batch":

        def change(frames: List[Frame]) -> None:
            frames[3].flags = Spec.ATOMIC_BATCH_FLAG
    elif case == "addition_with_little_gas":

        def change(frames: List[Frame]) -> None:
            frames[2].gas_limit = FRAME_GAS - 1
    elif case == "addition_with_little_state_gas":

        def change(frames: List[Frame]) -> None:
            frames[2].state_gas_limit = ROW_STATE_GAS - 1
    elif case == "removal_with_little_gas":

        def change(frames: List[Frame]) -> None:
            frames[3].gas_limit = FRAME_GAS - 1
    elif case == "addition_with_value":

        def change(frames: List[Frame]) -> None:
            frames[2].value = 1
    elif case == "removal_with_value":

        def change(frames: List[Frame]) -> None:
            frames[3].value = 1
    elif case == "addition_aimed_elsewhere":

        def change(frames: List[Frame]) -> None:
            frames[2].target = other
    elif case == "removal_aimed_elsewhere":

        def change(frames: List[Frame]) -> None:
            frames[3].target = other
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
