// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script} from "forge-std/Script.sol";
import {IAuthenticator, IKeystore, Keystore} from "src/keystore/Keystore.sol";

/// @title KeystoreFixture
/// @notice Writes frames/keystore/fixture.json: the runtime code of the reference Keystore of EIP-8571, of
///         RollingKeyAuthenticator, of RollingSlotAuthenticator and of KeystoreWallet, for the tests that run
///         them on the executable specification of EIP-8141 (frames/keystore/test_rolling_key_keystore.py,
///         frames/keystore/test_rolling_slot_keystore.py). The proof verifier and the test keys are those of
///         frames/fixture.json.
/// @dev forge script script/KeystoreFixture.s.sol
contract KeystoreFixture is Script {
    /// The proof verifier of everyday signatures, where script/FramesFixture.s.sol places it.
    address internal constant HOT = 0x00000000000000000000000000000000F7A3E001;
    /// Where the specification test places the Keystore and the authenticator. The code of the
    /// authenticator and of the wallet holds these addresses.
    address internal constant KEYSTORE = address(uint160(0xf7a3e010));
    address internal constant AUTHENTICATOR = address(uint160(0xf7a3e011));
    /// The authenticator that keeps the key in force in its own storage.
    address internal constant SLOT_AUTHENTICATOR = address(uint160(0xf7a3e012));

    function run() external {
        vm.etch(KEYSTORE, address(new Keystore()).code);
        vm.etch(AUTHENTICATOR, _create("frames/keystore/RollingKeyAuthenticator.bin", abi.encode(HOT, KEYSTORE)).code);
        vm.etch(SLOT_AUTHENTICATOR, _create("frames/keystore/RollingSlotAuthenticator.bin", abi.encode(HOT)).code);
        address wallet = _create("frames/keystore/KeystoreWallet.bin", abi.encode(KEYSTORE));

        string memory j = "fixture";
        vm.serializeAddress(j, "slotAuthenticator", SLOT_AUTHENTICATOR);
        vm.serializeBytes(j, "slotAuthenticatorCode", SLOT_AUTHENTICATOR.code);
        vm.serializeBytes(j, "rollSelector", abi.encodePacked(bytes4(keccak256("roll(bytes32,bytes32)"))));
        vm.serializeAddress(j, "keystore", KEYSTORE);
        vm.serializeBytes(j, "keystoreCode", KEYSTORE.code);
        vm.serializeAddress(j, "authenticator", AUTHENTICATOR);
        vm.serializeBytes(j, "authenticatorCode", AUTHENTICATOR.code);
        vm.serializeBytes(j, "walletCode", wallet.code);
        vm.serializeBytes(j, "addSignerSelector", abi.encodePacked(IKeystore.addSigner.selector));
        vm.serializeBytes(j, "removeSignerSelector", abi.encodePacked(IKeystore.removeSigner.selector));
        string memory out = vm.serializeBytes(
            j, "authenticateTransactionSelector", abi.encodePacked(IAuthenticator.authenticateTransaction.selector)
        );
        vm.writeJson(out, "frames/keystore/fixture.json");
    }

    /// @dev Deploys committed creation code with `args` behind it.
    function _create(string memory bin, bytes memory args) internal returns (address deployed) {
        bytes memory creation = abi.encodePacked(vm.parseBytes(vm.trim(vm.readFile(bin))), args);
        assembly ("memory-safe") {
            deployed := create(0, add(creation, 32), mload(creation))
        }
        require(deployed != address(0), "creation code did not deploy");
    }
}
