# Running the ERC-4337 account on a test network

`script/Demo4337.s.sol` deploys a `RollingAccount4337`, funds it with 0.02 ETH and sends one user
operation through the EntryPoint v0.7 (`0x0000000071727De22E5E9d8BAf0edAc6f37da032`), signed by the
stateful wallet of the Rust signer. The broadcaster acts as its own bundler and calls `handleOps` directly.

This has been run against a local fork of Sepolia (2026-12-03): deployment 1,567,398 gas, the first
`handleOps` of the account 176,393 gas, and the account's key rolled to the wallet's next root. It has not
been broadcast to the live network.

## 1. Build the signer and make two wallets

    cd signer && cargo build --release && cd ..
    mkdir -p wallets
    SEED=$(./signer/target/release/signer wallet-new wallets/hot.json hot 2)
    ./signer/target/release/signer wallet-new wallets/recovery.json recovery 3 $SEED

`wallets/` is in `.gitignore`. The files hold secret seeds in the clear: this is a test tool. For anything
you care about the recovery file belongs on a different machine from the hot one.

The wallet writes its file before it prints a signature, so a crash can waste a one-time key but never
reuse one. Do not copy a wallet file and sign from both copies.

## 2. Dry run on a local fork (no funds needed)

    anvil --fork-url https://ethereum-sepolia-rpc.publicnode.com --port 8546

In another shell, with the first of anvil's built-in test keys:

    HOT_WALLET=wallets/hot.json RECOVERY_WALLET=wallets/recovery.json \
    forge script script/Demo4337.s.sol --rpc-url http://127.0.0.1:8546 --broadcast \
      --private-key 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80

A dry run spends leaf 0 of tree 0 in `wallets/hot.json`. Make fresh wallets for the live run.

## 3. Live run on Sepolia

You need an account with about 0.03 Sepolia ETH. Keep its key in Foundry's keystore instead of on the
command line:

    cast wallet import sepolia-deployer --interactive

    HOT_WALLET=wallets/hot.json RECOVERY_WALLET=wallets/recovery.json \
    forge script script/Demo4337.s.sol --rpc-url https://ethereum-sepolia-rpc.publicnode.com \
      --broadcast --account sepolia-deployer

## What this does and does not show

It shows that the account validates and executes under the deployed EntryPoint, pays for itself, and that
the wallet and the chain agree on the next key.

It does not show that a public bundler accepts the operation. Bundlers simulate validation under the rules
of ERC-7562. The account reads and writes only its own storage during validation, which those rules allow,
but no bundler has checked it.
