# Running the ERC-4337 account on a test network

`script/Demo4337.s.sol` deploys a `RollingAccount4337`, funds it with 0.02 ETH and sends one user
operation through the EntryPoint v0.7 (`0x0000000071727De22E5E9d8BAf0edAc6f37da032`), signed by the
stateful wallet of the Rust signer. The broadcaster acts as its own bundler and calls `handleOps` directly.

## Live run on Sepolia, 2026-12-03

Account: `0x4381aa64C33df62B11ADAc71367a945B698b7F47`

| Step | Gas | Transaction |
|---|---|---|
| Deployment | 10,947,194 | block 12264999 |
| First user operation (creates the account's deposit and nonce records in the EntryPoint) | 339,410 | `0x2826723bcdc3e68b32226f95c79e74d84215c46b1cce32d48c070c7d2d4f6e82` |
| Second user operation | 143,560 | `0xe93dd9300a59c1ea0432e7c950e54dce4cc40f19332748286b6f7b9d5b527b3c` |

This account was made with an earlier parameter set (16-byte randomizer, signatures 8 bytes shorter;
commit `ad4e9b0`). The randomizer is 24 bytes since, see `docs/SECURITY.md`, so the current signer does not
produce signatures this account accepts, and it refuses the old wallet files by their profile name.

After each operation the root stored in the account equalled the root the wallet computes for the next
tree, and the account paid for its own gas from its balance.

Three things went wrong on the way and are worth knowing:

* **Sepolia prices state creation far higher than the rules a local fork applies.** The same deployment
  costs 1,567,398 gas on an anvil fork and about 11 million on the live network, and the first user
  operation 176,393 against 339,410. `forge script` estimates gas with local rules, so the first attempt
  ran out of gas. Pass `--gas-estimate-multiplier` as shown below. A steady-state operation, which creates
  no new state, is 143,560 live against about 113,000 in the local tests.
* **150k of verification gas was not enough for the first operation.** The EntryPoint answered
  "AA21 didn't pay prefund": depositing the prefund creates a storage record, which did not fit. The
  script now sets 1,500,000; unused gas is not charged.
* **The failed attempt had already been signed.** The operation with corrected gas limits is a different
  message, so the wallet took the next leaf of the same tree, and a later retry after an RPC error reused
  the existing signature without spending a leaf. This is the behaviour the 4-leaf trees exist for, seen
  on a real network.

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
      --broadcast --account sepolia-deployer --gas-estimate-multiplier 2000

The multiplier is needed because the script estimates gas with local rules, see above. To send another
operation from an account that is already deployed, add `ACCOUNT=<address>` to the environment.

## What this does and does not show

It shows that the account validates and executes under the deployed EntryPoint, pays for itself, and that
the wallet and the chain agree on the next key.

It does not show that a public bundler accepts the operation. Bundlers simulate validation under the rules
of ERC-7562. The account reads and writes only its own storage during validation, which those rules allow,
but no bundler has checked it.

The dry run on a fork is still useful for catching mistakes in the flow, but its gas figures are not the
live network's.
