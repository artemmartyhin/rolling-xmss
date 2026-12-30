// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {RollingAccount4337} from "src/accounts/RollingAccount4337.sol";
import {RollingAccountFactory} from "src/factory/RollingAccountFactory.sol";
import {PackedUserOperation} from "src/interfaces/IAccount.sol";

interface IEntryPoint {
    function getUserOpHash(PackedUserOperation calldata userOp) external view returns (bytes32);
    function handleOps(PackedUserOperation[] calldata ops, address payable beneficiary) external;
    function getNonce(address sender, uint192 key) external view returns (uint256);
}

/// @title Demo4337
/// @notice Deploys a RollingAccount4337, funds it and sends one user operation through the ERC-4337
///         EntryPoint v0.7, signed by the stateful wallet of the Rust signer. See docs/TESTNET.md.
/// @dev The broadcaster acts as its own bundler: it calls `handleOps` directly. That proves the account
///      against the deployed EntryPoint; it does not exercise a bundler's validation rules.
///
///      Environment:
///        SIGNER_PASSWORD  needed if the wallet files are sealed (or SIGNER_PASSWORD_FILE)
///        HOT_WALLET       path of a hot wallet file made with `signer wallet-new <file> hot 2 <chainId>`
///        RECOVERY_WALLET  path of a recovery wallet file made with
///                         `signer wallet-new <file> recovery <chainId> <pubSeed>`
///        FACTORY          optional: a deployed RollingAccountFactory. The account is then a 130-byte clone
///                         made by it instead of a full contract.
///        FUNDING          optional: wei sent to a new account, default 0.02 ether. It must cover the
///                         prefund of the operation: the three gas limits below times the maximum fee.
///        ACCOUNT          optional: an account deployed by an earlier run. Skips deployment and funding and
///                         only sends a user operation, signed for the account's current transaction number.
contract Demo4337 is Script {
    IEntryPoint internal constant EP = IEntryPoint(0x0000000071727De22E5E9d8BAf0edAc6f37da032);
    string internal constant SIGNER = "signer/target/release/signer";
    uint256 internal constant HEIGHT = 2;

    // Gas limits of the user operation. They are generous on purpose: on networks that price state
    // creation high (Sepolia after its 2026 upgrade), the first operation of an account creates its
    // deposit and nonce records in the EntryPoint, and 150k of verification gas is not enough for that
    // ("AA21 didn't pay prefund"). Unused gas is not charged.
    uint256 internal constant VERIFICATION_GAS = 1_500_000;
    uint256 internal constant CALL_GAS = 300_000;
    uint256 internal constant PRE_VERIFICATION_GAS = 100_000;
    uint256 internal constant MAX_FEE = 1 gwei;

    function _signer2(string memory cmd, string memory file) internal returns (bytes memory) {
        string[] memory a = new string[](3);
        a[0] = SIGNER;
        a[1] = cmd;
        a[2] = file;
        return vm.ffi(a);
    }

    function _signer3(string memory cmd, string memory file, string memory x) internal returns (bytes memory) {
        string[] memory a = new string[](4);
        a[0] = SIGNER;
        a[1] = cmd;
        a[2] = file;
        a[3] = x;
        return vm.ffi(a);
    }

    /// @dev The key in force goes to the wallet too: it refuses to sign for a key it does not derive. So
    ///      do the chain and the account: a wallet made for another chain or another account refuses.
    function _sign(string memory file, address account, uint256 chainNonce, bytes32 digest, bytes32 chainKey)
        internal
        returns (bytes memory)
    {
        string[] memory a = new string[](8);
        a[0] = SIGNER;
        a[1] = "wallet-sign";
        a[2] = file;
        a[3] = vm.toString(chainNonce);
        a[4] = vm.toString(digest);
        a[5] = vm.toString(chainKey);
        a[6] = vm.toString(block.chainid);
        a[7] = vm.toString(account);
        return vm.ffi(a);
    }

    function run() external {
        string memory hot = vm.envString("HOT_WALLET");
        string memory cold = vm.envString("RECOVERY_WALLET");
        require(address(EP).code.length != 0, "no EntryPoint v0.7 on this chain");

        bytes32 pubSeed = bytes32(_signer2("wallet-seed", hot));
        bytes32 root0 = bytes32(_signer3("wallet-root", hot, "0"));
        bytes32 recoveryKey = bytes32(_signer2("wallet-root", cold));

        RollingAccount4337 acct = RollingAccount4337(payable(vm.envOr("ACCOUNT", address(0))));
        if (address(acct) == address(0)) {
            vm.startBroadcast();
            address factory = vm.envOr("FACTORY", address(0));
            if (factory == address(0)) {
                acct = new RollingAccount4337(pubSeed, root0, HEIGHT, recoveryKey, address(EP));
            } else {
                acct = RollingAccount4337(
                    payable(RollingAccountFactory(factory)
                            .createAccount(pubSeed, root0, uint8(HEIGHT), recoveryKey, address(EP)))
                );
            }
            (bool funded,) = address(acct).call{value: vm.envOr("FUNDING", uint256(0.02 ether))}("");
            require(funded, "funding failed");
            vm.stopBroadcast();
        }
        console.log("account", address(acct));
        // The wallet's keys are made for its chain, and from the second tree on for its account. It is
        // told the address here, once, and signs for no other afterwards.
        _signer3("wallet-bind", hot, vm.toString(address(acct)));

        // One user operation: the account sends 1 wei to the broadcaster.
        (bytes32 keyInForce, uint64 nonce) = acct.keyState();
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0].sender = address(acct);
        ops[0].nonce = EP.getNonce(address(acct), 0);
        ops[0].callData = abi.encodeCall(RollingAccount4337.executeFromEntryPoint, (msg.sender, 1, ""));
        ops[0].accountGasLimits = bytes32((VERIFICATION_GAS << 128) | CALL_GAS); // verification | call
        ops[0].preVerificationGas = PRE_VERIFICATION_GAS;
        ops[0].gasFees = bytes32((MAX_FEE << 128) | MAX_FEE); // priority | max

        bytes32 nextRoot = bytes32(_signer3("wallet-root", hot, vm.toString(uint256(nonce) + 1)));
        bytes32 digest = acct.userOpDigest(EP.getUserOpHash(ops[0]), nextRoot);
        ops[0].signature = abi.encodePacked(nextRoot, _sign(hot, address(acct), nonce, digest, keyInForce));
        console.log("signature field bytes", ops[0].signature.length);

        vm.startBroadcast();
        EP.handleOps(ops, payable(msg.sender));
        vm.stopBroadcast();

        (bytes32 root, uint64 nonceAfter) = acct.keyState();
        require(nonceAfter == nonce + 1 && root == nextRoot, "key did not roll");
        console.log("transaction number after the operation", nonceAfter);
    }
}
