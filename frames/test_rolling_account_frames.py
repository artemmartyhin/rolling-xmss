"""
The rolling one-time-key account as the sender of EIP-8141 frame
transactions, run on the executable specification of the Bogota devnet.

Every transaction of the account is sent twice, from two builds of it:

    frames_only   RollingAccountFramesOnly (frames/RollingAccountFramesOnly.yul),
                  which uses the frame opcodes directly and does nothing else
    frame_env     RollingAccountFrames (src/accounts/RollingAccountFrames.sol),
                  the account with all its other paths, which reaches the
                  frame opcodes through the helper contract FrameEnv

This file belongs to the rolling-xmss repository. It is copied into
`tests/bogota/eip8141_frame_transactions/` of ethereum/execution-specs
(branch `devnets/bogota/3`) and filled there, see frames/README.md.

Environment:
    ROLLING_XMSS   path of the rolling-xmss checkout; it must hold
                   frames/fixture.json (forge script script/FramesFixture.s.sol)
                   and a built signer (signer/target/release/signer)
"""

import json
import os
import subprocess
from pathlib import Path
from typing import Callable, Dict, List, NamedTuple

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
    # the account's code holds the addresses of the verifiers and, in one
    # build, of FrameEnv, so all of them sit at fixed addresses
    pytest.mark.pre_alloc_mutable,
]

ROOT = Path(os.environ["ROLLING_XMSS"])
FIXTURE = json.loads((ROOT / "frames" / "fixture.json").read_text())
SIGNER = str(ROOT / "signer" / "target" / "release" / "signer")

ACCOUNT = Address(0x00000000000000000000000000000000ACC08141)
FRAME_ENV = Address(FIXTURE["frameEnv"])
HOT_VERIFIER = Address(FIXTURE["hotVerifier"])
RECOVERY_VERIFIER = Address(FIXTURE["recoveryVerifier"])
HEIGHT = FIXTURE["height"]
ROLL_GAS = FIXTURE["rollGas"]
SEED = bytes.fromhex(FIXTURE["pubSeed"][2:])

MODE_ASSERT = 4
"""The `ASSERT` frame mode of EIP-7906."""

HOT_PROOF_GAS = 29_500
"""
Execution gas of the proof frame of an everyday signature: the verifier's
cold access and its run. A proof frame is charged this in full, so it is
set close to what the verifier needs: the test signature needs 28,922, and
signatures differ by a few hundred gas with the digits of the message.
"""

RECOVERY_PROOF_GAS = 53_000
"""
Execution gas of the proof frame of a recovery signature, which needs
52,779.
"""

VERIFY_GAS = 30_000
"""Execution gas limit of the VERIFY frame. What it does not use is not charged."""

INVALID = TransactionException.TYPE_6_INVALID_FRAME_EXECUTION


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


def hot_root(tree: int) -> bytes:
    """Root of the everyday tree of transaction number `tree`, N bytes."""
    return signer(
        "ts-root",
        FIXTURE["skSeed"],
        FIXTURE["pubSeed"],
        str(HEIGHT),
        str(tree),
    )


def hot_key(tree: int) -> bytes:
    """FrameClaims.hotKey: the claim key that names one everyday tree."""
    return keccak(
        word(SEED)
        + word(hot_root(tree))
        + HEIGHT.to_bytes(32, "big")
        + tree.to_bytes(32, "big")
    )


class Build(NamedTuple):
    """One of the two builds of the account, and what it is charged."""

    code: str
    """Field of the fixture that holds its runtime code."""
    frame_env: bool
    """Whether it calls FrameEnv, which then has to be in the state."""
    gas: Dict[str, int]
    frame_gas: Dict[str, int]


def deploy(pre: Alloc, build: Build) -> Address:
    """
    Put the two proof verifiers and a funded account, at transaction
    number 0, in the state, and FrameEnv if this build of the account
    calls it.
    """
    if build.frame_env:
        pre.deploy_contract(code=FIXTURE["frameEnvCode"], address=FRAME_ENV)
    pre.deploy_contract(code=FIXTURE["hotVerifierCode"], address=HOT_VERIFIER)
    pre.deploy_contract(
        code=FIXTURE["recoveryVerifierCode"], address=RECOVERY_VERIFIER
    )
    return pre.deploy_contract(
        code=FIXTURE[build.code],
        storage={0: FIXTURE["accountSlot0"]},
        balance=10**18,
        address=ACCOUNT,
    )


def tagged(tag: str, sig_hash: bytes) -> str:
    """keccak256(abi.encode(tag, signature hash)): what the signer signs."""
    return "0x" + keccak(bytes.fromhex(tag[2:]) + sig_hash).hex()


def sig_hash_of(tx: Transaction) -> bytes:
    """
    The canonical signature hash. It covers the length of each proof and
    not its bytes, so it is the same before and after the proof is filled.
    """
    return bytes(tx.rlp_signing_bytes().keccak256())


def hot_proof_frame(tree: int, proof: bytes) -> Frame:
    """
    The proof frame of an everyday signature under the key of `tree`. The
    zero message stands for the transaction's signature hash.
    """
    return Frame(
        mode=Spec.MODE_PROOF,
        target=HOT_VERIFIER,
        data=Bytes(hot_key(tree) + bytes(32) + proof),
        gas_limit=HOT_PROOF_GAS,
        state_gas_limit=0,
    )


def hot_signature_length() -> int:
    """Length of a TS-XMSS signature of this profile and height."""
    return len(signer_hot(0, "0x" + "11" * 32))


def signer_hot(leaf: int, digest: str) -> bytes:
    """A TS-XMSS signature of `digest` by one-time key `leaf`."""
    return signer(
        "ts-sign",
        FIXTURE["skSeed"],
        FIXTURE["pubSeed"],
        str(HEIGHT),
        str(leaf),
        digest,
    )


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
    An everyday transaction: the proof, VERIFY, the roll to the next key,
    then the calls. `change` edits the frames before they are signed.
    """
    public = SEED + hot_root(tree)

    def build(proof: bytes) -> Transaction:
        frames = [
            hot_proof_frame(tree, proof),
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
        if change is not None:
            change(frames)
        return Transaction(sender=account, nonce=1, frames=frames, **tx_fields)

    placeholder = public + bytes(hot_signature_length())
    digest = tagged(FIXTURE["frameTag"], sig_hash_of(build(placeholder)))
    return build(public + signer_hot(leaf, digest))


# What the specification charges, in gas. The receipts are checked against these numbers when the tests
# are filled, and tools/check_figures.py holds the documents to them, so a figure cannot move unnoticed.
#
# RollingAccountFramesOnly, and the two transactions it is compared with:
GAS = {
    "call": 70_722,
    "transfer": 76_722,
    "sponsored": 74_274,
    "failed_call": 70_726,
    "recovery": 236_785,
    "secp256k1": 21_809,
    "leansphincs": 513_009,
}
FRAME_GAS = {
    "verify": 3_013,
    "verify_sponsored": 3_081,
    "roll": 10_525,
    "verify_recovery": 682,
    "roll_recovery": 13_940,
}
# RollingAccountFrames, whose VERIFY frame calls FrameEnv twice:
GAS_FRAME_ENV = {
    "call": 75_998,
    "transfer": 81_998,
    "sponsored": 79_556,
    "failed_call": 76_002,
    "recovery": 236_785,
}
FRAME_GAS_FRAME_ENV = {
    "verify": 7_881,
    "verify_sponsored": 7_955,
    "roll": 10_933,
    "verify_recovery": 5_375,
    "roll_recovery": 14_340,
}

BUILDS = {
    "frames_only": Build("framesOnlyCode", False, GAS, FRAME_GAS),
    "frame_env": Build("accountCode", True, GAS_FRAME_ENV, FRAME_GAS_FRAME_ENV),
}


@pytest.fixture(params=list(BUILDS))
def build(request: pytest.FixtureRequest) -> Build:
    """The build of the account a test sends its transaction from."""
    return BUILDS[request.param]


def receipts(
    *statuses: int,
    payer: Address = ACCOUNT,
    gas: int | None = None,
    frame_gas: List[int | None] | None = None,
) -> TransactionReceipt:
    """
    The expected receipt: who pays, how each frame ends, and, where given,
    the gas of the whole transaction and of single frames.
    """
    frame_gas = frame_gas or [None] * len(statuses)
    return TransactionReceipt(
        payer=payer,
        cumulative_gas_used=gas,
        frame_receipts=[
            FrameReceipt(status=status, gas_used=used)
            for status, used in zip(statuses, frame_gas, strict=True)
        ],
    )


def everyday_frames(build: Build) -> List[int | None]:
    """Gas of the frames of an everyday transaction with one call."""
    return [HOT_PROOF_GAS, build.frame_gas["verify"], build.frame_gas["roll"], None]


def rolled(next_root: bytes, number: int) -> int:
    """The account's slot 0 after a roll: the key, and the transaction number below it."""
    return int.from_bytes(word(next_root), "big") | number


OK = Spec.STATUS_SUCCESS
FAILED = Spec.STATUS_FAILURE


def test_transfer(
    state_test: StateTestFiller, pre: Alloc, build: Build
) -> None:
    """
    An everyday transaction: the proof frame checks a hash-based signature,
    the VERIFY frame tests for its claim and approves, the next frame
    installs the next key, and a fourth frame sends ETH with the account
    as the caller.
    """
    account = deploy(pre, build)
    recipient = pre.fund_eoa(amount=1)
    value = 10**17

    tx = everyday(
        account,
        [Frame(mode=Spec.MODE_SENDER, target=recipient, value=value)],
        expected_receipt=receipts(
            OK, OK, OK, OK, gas=build.gas["transfer"], frame_gas=everyday_frames(build)
        ),
    )

    state_test(
        pre=pre,
        tx=tx,
        post={
            account: Account(nonce=2, storage={0: rolled(hot_root(1), 1)}),
            recipient: Account(balance=1 + value),
        },
    )


def test_call(
    state_test: StateTestFiller, pre: Alloc, build: Build
) -> None:
    """
    The smallest useful transaction: the proof, validation, the roll, and
    one call to a contract that does nothing. Its gas is the cost of the
    account.
    """
    account = deploy(pre, build)
    target = pre.deploy_contract(code="0x00")

    tx = everyday(
        account,
        [Frame(mode=Spec.MODE_SENDER, target=target)],
        expected_receipt=receipts(
            OK, OK, OK, OK, gas=build.gas["call"], frame_gas=everyday_frames(build)
        ),
    )

    state_test(
        pre=pre,
        tx=tx,
        post={account: Account(nonce=2, storage={0: rolled(hot_root(1), 1)})},
    )


def test_failed_call_still_rolls(
    state_test: StateTestFiller, pre: Alloc, build: Build
) -> None:
    """
    The call after the roll fails. The transaction stays valid and the
    key has rolled: the signature is public, so it must not stay usable.
    """
    account = deploy(pre, build)
    reverter = pre.deploy_contract(code="0x5f5ffd")  # PUSH0 PUSH0 REVERT

    tx = everyday(
        account,
        [Frame(mode=Spec.MODE_SENDER, target=reverter)],
        expected_receipt=receipts(
            OK, OK, OK, FAILED, gas=build.gas["failed_call"], frame_gas=everyday_frames(build)
        ),
    )

    state_test(
        pre=pre,
        tx=tx,
        post={account: Account(nonce=2, storage={0: rolled(hot_root(1), 1)})},
    )


def test_sponsored(
    state_test: StateTestFiller, pre: Alloc, build: Build
) -> None:
    """
    Somebody else pays. The account approves execution only, the sponsor's
    VERIFY frame approves payment, and the roll is the first frame after
    both: the account looks past VERIFY frames for it.
    """
    account = deploy(pre, build)
    sponsor = pre.deploy_contract(
        code=Op.APPROVE(0, 0, Spec.APPROVE_PAYMENT), balance=10**18
    )
    target = pre.deploy_contract(code="0x00")

    def sponsored(frames: List[Frame]) -> None:
        frames[1].flags = Spec.APPROVE_EXECUTION
        frames.insert(
            2,
            Frame(
                mode=Spec.MODE_VERIFY,
                flags=Spec.APPROVE_PAYMENT,
                target=sponsor,
                gas_limit=VERIFY_GAS,
                state_gas_limit=0,
            ),
        )

    tx = everyday(
        account,
        [Frame(mode=Spec.MODE_SENDER, target=target)],
        change=sponsored,
        expected_receipt=receipts(
            OK,
            OK,
            OK,
            OK,
            OK,
            payer=sponsor,
            gas=build.gas["sponsored"],
            frame_gas=[
                HOT_PROOF_GAS,
                build.frame_gas["verify_sponsored"],
                None,
                build.frame_gas["roll"],
                None,
            ],
        ),
    )

    state_test(
        pre=pre,
        tx=tx,
        post={
            account: Account(
                nonce=2, balance=10**18, storage={0: rolled(hot_root(1), 1)}
            )
        },
    )


@pytest.mark.exception_test
@pytest.mark.parametrize(
    "case",
    [
        "bad_signature",
        "key_of_another_tree",
        "claim_under_another_verifier",
        "no_roll_frame",
        "roll_in_atomic_batch",
        "roll_with_little_gas",
        "roll_with_value",
        "roll_to_another_contract",
        "assert_frame",
    ],
)
def test_invalid(
    state_test: StateTestFiller, pre: Alloc, build: Build, case: str
) -> None:
    """
    Transactions the account must refuse to approve, which makes them
    invalid: nothing is charged and the key stays.

    Every `roll_*` case and `assert_frame` is a transaction whose
    signature is good and whose roll would not be certain to take effect.
    """
    account = deploy(pre, build)
    recipient = pre.fund_eoa(amount=1)
    other = pre.deploy_contract(code="0x00")
    accept_all = pre.deploy_contract(code="0x00")
    transfer = Frame(mode=Spec.MODE_SENDER, target=recipient, value=1)
    extra = [transfer]
    leaf = 0
    tree = 0
    change = None

    if case == "key_of_another_tree":
        # a proof that holds, by a key of tree 1, while the account is at tree 0
        leaf = 4
        tree = 1
    elif case == "claim_under_another_verifier":
        # the key in force, "proved" by a verifier that accepts everything
        def change(frames: List[Frame]) -> None:
            frames[0].target = accept_all
    elif case == "no_roll_frame":

        def change(frames: List[Frame]) -> None:
            del frames[2]
    elif case == "roll_in_atomic_batch":

        def change(frames: List[Frame]) -> None:
            frames[2].flags = Spec.ATOMIC_BATCH_FLAG
    elif case == "roll_with_little_gas":

        def change(frames: List[Frame]) -> None:
            frames[2].gas_limit = ROLL_GAS - 1
    elif case == "roll_with_value":

        def change(frames: List[Frame]) -> None:
            frames[2].value = 1
    elif case == "roll_to_another_contract":

        def change(frames: List[Frame]) -> None:
            frames[2].target = other
    elif case == "assert_frame":
        # an assertion that holds today; one that fails would undo the roll
        extra = [transfer, Frame(mode=MODE_ASSERT, target=other)]

    tx = everyday(
        account, extra, leaf=leaf, tree=tree, change=change, error=INVALID
    )
    if case == "bad_signature":
        raw = bytearray(tx.frames[0].data)
        raw[64 + len(SEED) + len(hot_root(0)) + 40] ^= 1
        tx.frames[0].data = Bytes(bytes(raw))

    state_test(pre=pre, tx=tx, post={})


def recovery(account: Address, extra: List[Frame], **tx_fields) -> Transaction:
    """
    A recovery: the proof of the stateless key, VERIFY, and the roll to a
    new key.
    """
    new_root = hot_root(1)
    public = SEED + bytes.fromhex(FIXTURE["recoveryKey"][2:])[: len(new_root)]
    key = bytes.fromhex(FIXTURE["recoveryClaimKey"][2:])

    def build(proof: bytes) -> Transaction:
        return Transaction(
            sender=account,
            nonce=1,
            frames=[
                Frame(
                    mode=Spec.MODE_PROOF,
                    target=RECOVERY_VERIFIER,
                    data=Bytes(key + bytes(32) + proof),
                    gas_limit=RECOVERY_PROOF_GAS,
                    state_gas_limit=0,
                ),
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
                        + word(new_root)
                    ),
                    gas_limit=ROLL_GAS,
                    state_gas_limit=0,
                ),
                *[frame.model_copy() for frame in extra],
            ],
            **tx_fields,
        )

    def sign(digest: str) -> bytes:
        return signer(
            "fors-sign", FIXTURE["skSeedRecovery"], FIXTURE["pubSeed"], digest
        )

    length = len(sign("0x" + "11" * 32))
    digest = tagged(
        FIXTURE["frameRecoverTag"], sig_hash_of(build(public + bytes(length)))
    )
    return build(public + sign(digest))


def test_recovery(
    state_test: StateTestFiller, pre: Alloc, build: Build
) -> None:
    """
    Recovery by frame transaction: the stateless key signs, and the
    only frame after validation installs the new key.
    """
    account = deploy(pre, build)

    tx = recovery(
        account,
        [],
        expected_receipt=receipts(
            OK,
            OK,
            OK,
            gas=build.gas["recovery"],
            frame_gas=[
                RECOVERY_PROOF_GAS,
                build.frame_gas["verify_recovery"],
                build.frame_gas["roll_recovery"],
            ],
        ),
    )

    state_test(
        pre=pre,
        tx=tx,
        post={account: Account(nonce=2, storage={0: rolled(hot_root(1), 1)})},
    )


@pytest.mark.exception_test
def test_recovery_key_cannot_make_calls(
    state_test: StateTestFiller, pre: Alloc, build: Build
) -> None:
    """A recovery transaction with a frame after its roll is invalid."""
    account = deploy(pre, build)
    recipient = pre.fund_eoa(amount=1)

    tx = recovery(
        account,
        [Frame(mode=Spec.MODE_SENDER, target=recipient, value=10**17)],
        error=INVALID,
    )

    state_test(pre=pre, tx=tx, post={})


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
            cumulative_gas_used=GAS["secp256k1"]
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
            cumulative_gas_used=GAS["leansphincs"]
        ),
    )

    state_test(pre=pre, tx=tx, post={sender: Account(nonce=2)})
