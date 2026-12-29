// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {IKeystore, Keystore} from "src/keystore/Keystore.sol";

/// @title KeystoreKeyTest
/// @notice What a local EVM can say about the key as a row of the Keystore of EIP-8571: the Keystore calls a
///         key change takes, the storage slots the specification test writes by hand, and that
///         RollingKeyAuthenticator answers for no key outside a frame transaction. What the authenticator
///         decides inside one is tested on the executable specification
///         (frames/keystore/test_rolling_key_keystore.py), because a local EVM has no frame opcodes.
contract KeystoreKeyTest is Test {
    address internal constant ACCOUNT = address(0xACC08571);
    address internal constant VERIFIER = address(0xF7A3E001);
    bytes32 internal constant ID = keccak256("tree 0");
    bytes32 internal constant NEXT = keccak256("tree 1");

    Keystore internal keystore;
    address internal authenticator;

    function setUp() public {
        keystore = new Keystore();
        bytes memory creation = abi.encodePacked(
            vm.parseBytes(vm.trim(vm.readFile("frames/keystore/RollingKeyAuthenticator.bin"))),
            abi.encode(VERIFIER, address(keystore))
        );
        address deployed;
        assembly ("memory-safe") {
            deployed := create(0, add(creation, 32), mload(creation))
        }
        require(deployed != address(0), "the authenticator did not deploy");
        authenticator = deployed;

        vm.prank(ACCOUNT);
        keystore.addSigner(ID, 0, authenticator);
    }

    /// The two calls of a key change, in the order the authenticator insists on.
    function test_AKeyChangeAddsTheNextRowAndRemovesTheOneThatSigned() public {
        vm.startPrank(ACCOUNT);
        keystore.addSigner(NEXT, 0, authenticator);
        keystore.removeSigner(ID);
        vm.stopPrank();

        (uint256 all, uint256 full) = keystore.signerCount(ACCOUNT);
        assertEq(all, 1);
        assertEq(full, 1);
        (, address old) = keystore.signer(ACCOUNT, ID);
        assertEq(old, address(0));
        (bytes12 config, address current) = keystore.signer(ACCOUNT, NEXT);
        assertEq(config, bytes12(0));
        assertEq(current, authenticator);
    }

    /// Why the removal comes second: on its own it would take the account's last full key.
    function test_TheRowThatSignedCannotGoBeforeTheNextOneIsThere() public {
        vm.prank(ACCOUNT);
        vm.expectRevert(IKeystore.NoFullKey.selector);
        keystore.removeSigner(ID);
    }

    /// Why the authenticator insists on a zero config for the row that is added: a limited key does not
    /// count as a full one, so the removal after it would fail and the key that signed would stay.
    function test_ALimitedKeyDoesNotLetTheFullKeyGo() public {
        vm.startPrank(ACCOUNT);
        keystore.addSigner(NEXT, bytes12(uint96(1)), authenticator);
        vm.expectRevert(IKeystore.NoFullKey.selector);
        keystore.removeSigner(ID);
        vm.stopPrank();
    }

    /// What the authenticator cannot rule out and leaves to the signer: a row under the next id already.
    function test_AnIdThatIsAlreadyARowCannotBeAddedAgain() public {
        vm.prank(ACCOUNT);
        vm.expectRevert(abi.encodeWithSelector(IKeystore.DuplicateSigner.selector, ID));
        keystore.addSigner(ID, 0, authenticator);
    }

    /// The slots frames/keystore/test_rolling_key_keystore.py places in the state, as EIP-8571 fixes them.
    function test_TheRowAndTheCountsAreWhereTheSpecificationTestPutsThem() public view {
        bytes32 row = keccak256(abi.encode(ACCOUNT, keccak256(abi.encode(ID, uint256(2)))));
        assertEq(vm.load(address(keystore), row), bytes32(uint256(uint160(authenticator))));
        bytes32 counts = keccak256(abi.encode(ACCOUNT, uint256(0)));
        assertEq(vm.load(address(keystore), counts), bytes32((uint256(1) << 128) | 1));
    }

    /// Outside a frame transaction there is no claim to test for, so the authenticator names no key, and a
    /// one-time key gives no signature of a bare hash.
    function test_OutsideAFrameTransactionNoKeyIsNamed() public view {
        bytes memory auth = abi.encodePacked(authenticator, ID);
        (bytes32 id, bytes12 config) = keystore.authenticateTransaction(ACCOUNT, auth);
        assertEq(id, bytes32(0));
        assertEq(config, bytes12(0));
        (id, config) = keystore.authenticate(ACCOUNT, keccak256("a message"), auth);
        assertEq(id, bytes32(0));
        assertEq(config, bytes12(0));
    }
}
