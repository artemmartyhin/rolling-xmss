"""
RollingAccountFrames as the sender of EIP-8141 frame transactions, run on the
executable specification of the frames devnet.

This file belongs to the rolling-xmss repository. It is copied into
`tests/bogota/eip8141_frame_transactions/` of ethereum/execution-specs
(branch `devnets/frames/1`) and filled there, see frames/README.md.

Environment:
    ROLLING_XMSS   path of the rolling-xmss checkout; it must hold
                   frames/fixture.json (forge script script/FramesFixture.s.sol)
                   and a built signer (signer/target/release/signer)
"""

import json
import os
import subprocess
from pathlib import Path
from typing import List

import pytest
from execution_testing import (
    Account,
    Address,
    Alloc,
    Bytes,
    Frame,
    FrameReceipt,
    FrameSignature,
    Hash,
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
    # the account's code holds the address of FrameEnv, so both sit at fixed addresses
    pytest.mark.pre_alloc_mutable,
]

ROOT = Path(os.environ["ROLLING_XMSS"])
FIXTURE = json.loads((ROOT / "frames" / "fixture.json").read_text())
SIGNER = str(ROOT / "signer" / "target" / "release" / "signer")

ACCOUNT = Address(0x00000000000000000000000000000000ACC08141)
FRAME_ENV = Address(FIXTURE["frameEnv"])
HEIGHT = FIXTURE["height"]
ROLL_GAS = FIXTURE["rollGas"]
N = (len(FIXTURE["accountSlot0"]) - 2) // 2  # 32; hash values are the high bytes
VERIFY_GAS = 100_000
"""Execution gas of the VERIFY frame: the EIP's public mempool cap."""

POST_TX = 3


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
    return word(
        signer(
            "ts-root",
            FIXTURE["skSeed"],
            FIXTURE["pubSeed"],
            str(HEIGHT),
            str(tree),
        )
    )


def deploy(pre: Alloc) -> Address:
    """Put FrameEnv and a funded account, at transaction number 0, in the state."""
    pre.deploy_contract(code=FIXTURE["frameEnvCode"], address=FRAME_ENV)
    return pre.deploy_contract(
        code=FIXTURE["accountCode"],
        storage={0: FIXTURE["accountSlot0"]},
        balance=10**18,
        address=ACCOUNT,
    )


def digest(tag: str, tx: Transaction) -> str:
    """keccak256(abi.encode(tag, signature hash of the transaction))."""
    sig_hash = tx.rlp_signing_bytes().keccak256()
    return "0x" + Bytes(bytes.fromhex(tag[2:]) + bytes(sig_hash)).keccak256().hex().removeprefix("0x")


def everyday_frames(next_root: bytes, extra: List[Frame]) -> List[Frame]:
    """VERIFY, then the roll to `next_root`, then the calls."""
    return [
        Frame(
            mode=Spec.MODE_VERIFY,
            flags=Spec.APPROVE_EXECUTION_AND_PAYMENT,
            data=FIXTURE["validateFrame"],
            gas_limit=VERIFY_GAS,
            state_gas_limit=0,
        ),
        Frame(
            mode=Spec.MODE_SENDER,
            data=Bytes(bytes.fromhex(FIXTURE["rollSelector"][2:]) + next_root),
            gas_limit=ROLL_GAS,
            state_gas_limit=0,
        ),
        *extra,
    ]


def sign_everyday(tx: Transaction, leaf: int) -> None:
    """Fill signature entry 0 with a TS-XMSS signature by one-time key `leaf`."""
    tx.signatures[0].signature = Bytes(
        signer(
            "ts-sign",
            FIXTURE["skSeed"],
            FIXTURE["pubSeed"],
            str(HEIGHT),
            str(leaf),
            digest(FIXTURE["frameTag"], tx),
        )
    )


def rolled(next_root: bytes, number: int) -> int:
    """The account's slot 0 after a roll: the key, and the transaction number below it."""
    return int.from_bytes(next_root, "big") | number


def test_transfer(state_test: StateTestFiller, pre: Alloc) -> None:
    """
    An everyday transaction: the VERIFY frame checks a hash-based
    signature and approves, the next frame installs the next key, and
    a third frame sends ETH with the account as the caller.
    """
    account = deploy(pre)
    recipient = pre.fund_eoa(amount=1)
    next_root = hot_root(1)
    value = 10**17

    tx = Transaction(
        sender=account,
        nonce=1,
        frames=everyday_frames(
            next_root,
            [Frame(mode=Spec.MODE_SENDER, target=recipient, value=value)],
        ),
        signatures=[FrameSignature(scheme=Spec.SCHEME_ARBITRARY)],
        expected_receipt=TransactionReceipt(
            payer=account,
            frame_receipts=[
                FrameReceipt(status=Spec.STATUS_SUCCESS),
                FrameReceipt(status=Spec.STATUS_SUCCESS),
                FrameReceipt(status=Spec.STATUS_SUCCESS),
            ],
        ),
    )
    sign_everyday(tx, leaf=0)

    state_test(
        pre=pre,
        tx=tx,
        post={
            account: Account(nonce=2, storage={0: rolled(next_root, 1)}),
            recipient: Account(balance=1 + value),
        },
    )


def test_call(state_test: StateTestFiller, pre: Alloc) -> None:
    """
    The smallest useful transaction: validation, the roll, and one call
    to a contract that does nothing. Its gas is the cost of the account.
    """
    account = deploy(pre)
    target = pre.deploy_contract(code="0x00")
    next_root = hot_root(1)

    tx = Transaction(
        sender=account,
        nonce=1,
        frames=everyday_frames(
            next_root, [Frame(mode=Spec.MODE_SENDER, target=target)]
        ),
        signatures=[FrameSignature(scheme=Spec.SCHEME_ARBITRARY)],
        expected_receipt=TransactionReceipt(
            payer=account,
            frame_receipts=[
                FrameReceipt(status=Spec.STATUS_SUCCESS),
                FrameReceipt(status=Spec.STATUS_SUCCESS),
                FrameReceipt(status=Spec.STATUS_SUCCESS),
            ],
        ),
    )
    sign_everyday(tx, leaf=0)

    state_test(
        pre=pre,
        tx=tx,
        post={account: Account(nonce=2, storage={0: rolled(next_root, 1)})},
    )


def test_failed_call_still_rolls(state_test: StateTestFiller, pre: Alloc) -> None:
    """
    The call after the roll fails. The transaction stays valid and the
    key has rolled: the signature is public, so it must not stay usable.
    """
    account = deploy(pre)
    reverter = pre.deploy_contract(code="0x5f5ffd")  # PUSH0 PUSH0 REVERT
    next_root = hot_root(1)

    tx = Transaction(
        sender=account,
        nonce=1,
        frames=everyday_frames(
            next_root, [Frame(mode=Spec.MODE_SENDER, target=reverter)]
        ),
        signatures=[FrameSignature(scheme=Spec.SCHEME_ARBITRARY)],
        expected_receipt=TransactionReceipt(
            payer=account,
            frame_receipts=[
                FrameReceipt(status=Spec.STATUS_SUCCESS),
                FrameReceipt(status=Spec.STATUS_SUCCESS),
                FrameReceipt(status=Spec.STATUS_FAILURE),
            ],
        ),
    )
    sign_everyday(tx, leaf=0)

    state_test(
        pre=pre,
        tx=tx,
        post={account: Account(nonce=2, storage={0: rolled(next_root, 1)})},
    )


@pytest.mark.exception_test
@pytest.mark.parametrize(
    "case",
    [
        "bad_signature",
        "key_of_another_tree",
        "no_roll_frame",
        "roll_in_atomic_batch",
        "roll_with_little_gas",
        "roll_to_another_contract",
    ],
)
def test_invalid(state_test: StateTestFiller, pre: Alloc, case: str) -> None:
    """
    Transactions the account must refuse to approve, which makes them
    invalid: nothing is charged and the key stays.
    """
    account = deploy(pre)
    recipient = pre.fund_eoa(amount=1)
    other = pre.deploy_contract(code="0x00")
    next_root = hot_root(1)
    transfer = Frame(mode=Spec.MODE_SENDER, target=recipient, value=1)
    frames = everyday_frames(next_root, [transfer])
    leaf = 0

    if case == "key_of_another_tree":
        leaf = 4  # a valid signature by a key of tree 1
    elif case == "no_roll_frame":
        frames = [frames[0], transfer]
    elif case == "roll_in_atomic_batch":
        frames[1].flags = Spec.ATOMIC_BATCH_FLAG
    elif case == "roll_with_little_gas":
        frames[1].gas_limit = ROLL_GAS - 1
    elif case == "roll_to_another_contract":
        frames[1].target = other

    tx = Transaction(
        sender=account,
        nonce=1,
        frames=frames,
        signatures=[FrameSignature(scheme=Spec.SCHEME_ARBITRARY)],
        error=TransactionException.TYPE_6_INVALID_FRAME_EXECUTION,
    )
    sign_everyday(tx, leaf=leaf)
    if case == "bad_signature":
        raw = bytearray(tx.signatures[0].signature)
        raw[40] ^= 1
        tx.signatures[0].signature = Bytes(bytes(raw))

    state_test(pre=pre, tx=tx, post={})


def test_recovery(state_test: StateTestFiller, pre: Alloc) -> None:
    """
    Recovery by frame transaction: the stateless key signs, and the
    only other frame installs the new key.
    """
    account = deploy(pre)
    new_root = hot_root(1)

    tx = Transaction(
        sender=account,
        nonce=1,
        frames=[
            Frame(
                mode=Spec.MODE_VERIFY,
                flags=Spec.APPROVE_EXECUTION_AND_PAYMENT,
                data=FIXTURE["validateRecoveryFrame"],
                gas_limit=VERIFY_GAS,
                state_gas_limit=0,
            ),
            Frame(
                mode=Spec.MODE_SENDER,
                data=Bytes(
                    bytes.fromhex(FIXTURE["rollByRecoverySelector"][2:])
                    + new_root
                ),
                gas_limit=ROLL_GAS,
                state_gas_limit=0,
            ),
        ],
        signatures=[FrameSignature(scheme=Spec.SCHEME_ARBITRARY)],
        expected_receipt=TransactionReceipt(
            payer=account,
            frame_receipts=[
                FrameReceipt(status=Spec.STATUS_SUCCESS),
                FrameReceipt(status=Spec.STATUS_SUCCESS),
            ],
        ),
    )
    tx.signatures[0].signature = Bytes(
        signer(
            "fors-sign",
            FIXTURE["skSeedRecovery"],
            FIXTURE["pubSeed"],
            digest(FIXTURE["frameRecoverTag"], tx),
        )
    )

    state_test(
        pre=pre,
        tx=tx,
        post={account: Account(nonce=2, storage={0: rolled(new_root, 1)})},
    )


@pytest.mark.exception_test
def test_recovery_key_cannot_make_calls(
    state_test: StateTestFiller, pre: Alloc
) -> None:
    """A recovery transaction with a frame after its roll is invalid."""
    account = deploy(pre)
    recipient = pre.fund_eoa(amount=1)
    new_root = hot_root(1)

    tx = Transaction(
        sender=account,
        nonce=1,
        frames=[
            Frame(
                mode=Spec.MODE_VERIFY,
                flags=Spec.APPROVE_EXECUTION_AND_PAYMENT,
                data=FIXTURE["validateRecoveryFrame"],
                gas_limit=VERIFY_GAS,
                state_gas_limit=0,
            ),
            Frame(
                mode=Spec.MODE_SENDER,
                data=Bytes(
                    bytes.fromhex(FIXTURE["rollByRecoverySelector"][2:])
                    + new_root
                ),
                gas_limit=ROLL_GAS,
                state_gas_limit=0,
            ),
            Frame(mode=Spec.MODE_SENDER, target=recipient, value=10**17),
        ],
        signatures=[FrameSignature(scheme=Spec.SCHEME_ARBITRARY)],
        error=TransactionException.TYPE_6_INVALID_FRAME_EXECUTION,
    )
    tx.signatures[0].signature = Bytes(
        signer(
            "fors-sign",
            FIXTURE["skSeedRecovery"],
            FIXTURE["pubSeed"],
            digest(FIXTURE["frameRecoverTag"], tx),
        )
    )

    state_test(pre=pre, tx=tx, post={})
