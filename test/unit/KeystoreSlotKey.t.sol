// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Keystore} from "src/keystore/Keystore.sol";

interface IRollingSlotAuthenticator {
    event KeyRolled(address indexed account, bytes32 indexed id, bytes32 key);

    function roll(bytes32 id, bytes32 next) external;
    function keyOf(address account, bytes32 id) external view returns (bytes32);
}

/// @title KeystoreSlotKeyTest
/// @notice What a local EVM can say about RollingSlotAuthenticator, the key type of the Keystore of EIP-8571
///         that keeps the key in force in its own storage: who can write which word, where the word is, and
///         that it answers for no key outside a frame transaction. What it decides inside one is tested on
///         the executable specification (frames/keystore/test_rolling_slot_keystore.py), because a local
///         EVM has no frame opcodes.
contract KeystoreSlotKeyTest is Test {
    address internal constant ACCOUNT = address(0xACC08571);
    address internal constant STRANGER = address(0xBAD);
    address internal constant VERIFIER = address(0xF7A3E001);
    bytes32 internal constant ID = keccak256("rolling-xmss: the everyday key");
    bytes32 internal constant KEY = keccak256("tree 0");
    bytes32 internal constant NEXT = keccak256("tree 1");

    Keystore internal keystore;
    IRollingSlotAuthenticator internal authenticator;

    function setUp() public {
        keystore = new Keystore();
        bytes memory creation = abi.encodePacked(
            vm.parseBytes(vm.trim(vm.readFile("frames/keystore/RollingSlotAuthenticator.bin"))), abi.encode(VERIFIER)
        );
        address deployed;
        assembly ("memory-safe") {
            deployed := create(0, add(creation, 32), mload(creation))
        }
        require(deployed != address(0), "the authenticator did not deploy");
        authenticator = IRollingSlotAuthenticator(deployed);

        vm.startPrank(ACCOUNT);
        keystore.addSigner(ID, 0, deployed);
        authenticator.roll(ID, KEY);
        vm.stopPrank();
    }

    /// A key change is one call to the authenticator, and the Keystore is not written to.
    function test_ARollReplacesTheKeyAndLeavesTheKeystoreAlone() public {
        vm.record();
        vm.expectEmit(address(authenticator));
        emit IRollingSlotAuthenticator.KeyRolled(ACCOUNT, ID, NEXT);
        vm.prank(ACCOUNT);
        authenticator.roll(ID, NEXT);

        assertEq(authenticator.keyOf(ACCOUNT, ID), NEXT);
        (, bytes32[] memory written) = vm.accesses(address(keystore));
        assertEq(written.length, 0);
        (uint256 all, uint256 full) = keystore.signerCount(ACCOUNT);
        assertEq(all, 1);
        assertEq(full, 1);
    }

    /// The word is the caller's own: nobody else can replace an account's key.
    function test_ARollWritesOnlyTheCallersOwnWord() public {
        vm.prank(STRANGER);
        authenticator.roll(ID, NEXT);

        assertEq(authenticator.keyOf(ACCOUNT, ID), KEY);
        assertEq(authenticator.keyOf(STRANGER, ID), NEXT);
    }

    /// The Keystore does not tell the authenticator that a row is gone, so the key under its id stays, and a
    /// row added again under the same id is answered for by that key. A wallet that retires a chain of keys
    /// ends it with roll(id, 0), or never uses the id again.
    function test_ARemovedRowLeavesItsKeyUntilTheChainIsEnded() public {
        vm.startPrank(ACCOUNT);
        keystore.addSigner(keccak256("another full key"), 0, address(authenticator));
        keystore.removeSigner(ID);
        assertEq(authenticator.keyOf(ACCOUNT, ID), KEY);

        authenticator.roll(ID, bytes32(0));
        keystore.addSigner(ID, 0, address(authenticator));
        vm.stopPrank();
        assertEq(authenticator.keyOf(ACCOUNT, ID), bytes32(0));
    }

    /// The slot frames/keystore/test_rolling_slot_keystore.py places in the state: keccak256(account || id),
    /// the form ERC-7562 calls storage associated with the account.
    function test_TheKeyIsWhereTheSpecificationTestPutsIt() public view {
        bytes32 slot = keccak256(abi.encode(ACCOUNT, ID));
        assertEq(vm.load(address(authenticator), slot), KEY);
    }

    /// A call of another length, or one that carries value, is refused, so the frame that makes it would
    /// revert. The authenticator answers only for a roll frame of the exact length and without value.
    function test_ARollOfAnotherShapeIsRefused() public {
        vm.deal(ACCOUNT, 1);
        vm.startPrank(ACCOUNT);
        (bool ok,) = address(authenticator).call(abi.encodePacked(authenticator.roll.selector, ID, NEXT, bytes1(0)));
        assertFalse(ok);
        (ok,) = address(authenticator).call{value: 1}(abi.encodeCall(authenticator.roll, (ID, NEXT)));
        assertFalse(ok);
        vm.stopPrank();
        assertEq(authenticator.keyOf(ACCOUNT, ID), KEY);
    }

    /// Outside a frame transaction there is no claim to test for, so the authenticator names no key, and a
    /// one-time key gives no signature of a bare hash.
    function test_OutsideAFrameTransactionNoKeyIsNamed() public view {
        bytes memory auth = abi.encodePacked(address(authenticator), ID);
        (bytes32 id, bytes12 config) = keystore.authenticateTransaction(ACCOUNT, auth);
        assertEq(id, bytes32(0));
        assertEq(config, bytes12(0));
        (id, config) = keystore.authenticate(ACCOUNT, keccak256("a message"), auth);
        assertEq(id, bytes32(0));
        assertEq(config, bytes12(0));
    }
}
