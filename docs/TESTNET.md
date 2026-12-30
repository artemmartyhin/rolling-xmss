# Running the ERC-4337 account on a test network

`script/Demo4337.s.sol` deploys a `RollingAccount4337`, funds it with 0.02 ETH (or `FUNDING` wei) and sends one user
operation through the EntryPoint v0.7 (`0x0000000071727De22E5E9d8BAf0edAc6f37da032`), signed by the
stateful wallet of the Rust signer. The broadcaster acts as its own bundler and calls `handleOps` directly.

## Live on Sepolia

The code of 2026-12-05, both parameter sets. Every path of the account has run on a live network:
creation through the factory, user operations through the EntryPoint, direct calls and a recovery. After
each step the root in the account equalled the root the wallet computes for the next tree.

The code has changed once since in a way that touches these runs: on 2026-12-26 a direct call gained a
gas floor, which the owner signs in the low 32 bits of the word with the next root. The contracts of
2026-12-05 in the tables further down are the ones without that check. The calldata has the same layout,
so their direct calls are valid for the current code too, as calls without a floor. The current code went
to Sepolia the same day, next section. User operations and the recovery were not run again on it.

### The gas floor, 2026-12-26 (`l1`)

The code of commit `be478c7`: a new factory, a new account, and the case the floor exists for. The owner
signed a direct call with a floor of 1,000,000 gas, and it was relayed twice with the same signature.

| | Address or transaction | Gas |
|---|---|---|
| Factory | `0xb05532a7804a8cdc18d187d6cd5df76865c0fff0` | 14,985,535 to deploy (`0x5652b399c541f1a724dda039c490292ee670f547aecdb1e5b11b66dea973688c`) |
| Implementation behind the clones | `0xC9c5e834AcA76864803675dCcA7C5448719810A2` | included above |
| Account, a 130-byte clone | `0xEe9Fd4D2E283b029bf899aa21eB36e56dc85147B` | 531,198 to create (`0x356de3bba79a86bcd5753605b0b00ba7842b10f2a888d7917bb74cbf273c5456`) |
| Direct `execute`, floor 1,000,000, relayed with a gas limit of 300,000 | `0xedb1f6ad559b92fedf8ba46908d04319713268fb80cf579d6cc0c7169a4ed716` | 66,909, reverted with `InsufficientGas` |
| The same signature, relayed with a gas limit of 1,300,000 | `0x6e175bba5a3f4c4f1aab6604acc5fe3d3601452160b3dc5a4e4dfabb59802ec2` | 69,831 |
| Direct `execute`, an empty call to a fresh address, floor 50,000 | `0x6a4a688d3d00a335e431982107a6a19c268888a6ad1d639310541a2c2b69c4f7` | 72,587 |

The account's key state was read after each step. After the reverted relay it had not moved: the same
root, transaction number 0. After each of the two calls that landed it was the root the wallet computes
for the next tree, with the bits of the floor not stored. The local tests under the Amsterdam profile give
73,487 for the last row. The row before it is cheaper mostly because its callee is the sender of the
transaction, an address that is already warm.

### Default parameter set `l1` (16-byte hash values)

| | Address or transaction | Gas |
|---|---|---|
| Factory | `0x2ee03f0c85c7ea98ee7f9d71a50e0b13bbd5c4fe` | 14,757,291 to deploy, once for everybody (`0x9e4f19ff64dd4c2d6c56d9262ac9374e9b5154c7a9bf99726e5650e80add6596`) |
| Implementation behind the clones | `0x5f25C32f79C9A2aFD29c192D60EC3be39E22D1c5` | included above |
| Account, a 130-byte clone | `0x5Fb96F8d99D6896EDe86b28D1d5A1a7845A62AB2` | 531,198 to create (`0xef6f309f1bd53ffea319ca513349b7f3f91a9c9e3ba941f03e3192eae208dbec`) |
| First user operation | `0xec3fc8000f745ae912513e2d2063f0807127591c3634963fd6fbe70d12e72182` | 340,934 |
| Second user operation | `0x0f9420d17f43fc1cd2fe0c76cc9e8ec796177d89c69ccb25264b4254221f6e7e` | 145,106 |
| Direct `execute` sending 1 wei, 572-byte signature | `0x4ce3cc23f18d64f1d72f9ce8b2d3e3416e0258d9ebdf9d295b9ac2e309b51060` | 78,857 |
| `recover` with the stateless key, 3,352-byte signature | `0x67c21470262fd08b3fc97116a8750b1af333471a64c4e86849c7e54c7104e019` | 236,440 |
| Direct `execute` with an empty call, after the recovery | `0x40f2ccb378096cd3e86bdb9e2ed3214ba7a35605e26468cfd969e9678d51446d` | 72,541 |

The local tests under the Amsterdam profile gave 531,338 for creation, 73,429 for the empty direct call
through a clone and exactly 236,440 for the recovery.

### Through public bundlers

`tools/bundler_op.py`, 2026-12-23, the `l1` account above. Each operation is an empty call from the account
to itself with a 572-byte signature. It was submitted with `eth_sendUserOperation` and put on chain by the
bundler's own key, not by this repository's.

| Bundler | Bundle transaction | Sent by | Gas of the bundle transaction | Gas charged to the operation |
|---|---|---|---|---|
| Pimlico, public endpoint | `0x0ef69a1c62334d769b3510f094144b6f3355939868887763486db0813c85d4d8` | `0x4337d84ad7d2902a6641f5b6b799846df80b1b59` | 125,363 | 180,810 |
| Candide, public endpoint | `0xd329399a77a3d608cd0b44b09e68cd326a955b9350a26ea18ccbd2d5b8e39437` | `0x3cfdc212769c890907bce93d3d8c2c53de6a7a89` | 125,315 | 180,499 |

The charge is higher than the gas of the bundle because `preVerificationGas` is charged in full: 100,311
by Pimlico's estimate for an operation of this size. After each operation the account's key was the root
the wallet computes for the next tree.

That account already had a deposit in the EntryPoint. A new one has none, and on 2026-12-27 both
bundlers refused to estimate the first operation of a new account: "AA21 didn't pay prefund". A bundler
estimates with a placeholder signature, the EntryPoint checks the prefund before it looks at the verdict,
and the account returned its verdict on a wrong signature without paying. With the simulation told that
the account had a deposit, both estimated it, so nothing else stood in the way. The account now pays its
prefund in both cases, as the reference accounts do. The factories in the other sections of this page
were deployed before that change; the next section is the run with it.

### From a browser tab, 2026-12-28 (`l1`)

The code of commit `bd5a699`, which pays the prefund on a wrong signature too, behind a new factory. Two
new accounts sent their operations with the wallet of [`web/`](../web): one from a terminal
(`web/scripts/sepolia.ts`), one from the page open in Chrome, where the seeds were made in the tab and
the signatures by the WebAssembly module. Neither account had a deposit in the EntryPoint. Both public
bundlers estimated their first operations with no help, and included them.

| | Address or transaction | Gas |
|---|---|---|
| Factory | `0xa7963771151149b59b2712caa0ee4fe2719305b4` | 15,045,817 to deploy (`0x3c1df60a331547288f48aaa17c746592b1d852c8a8b0393ba793c2a6df8acb5b`) |
| Implementation behind the clones | `0x863b5B41EC3B2670E4f7fC3DF5744d05aDD5708b` | included above |
| Account of the terminal wallet | `0x68045B7e705E11364111F1e56e2fdA4a9BE297E5` | |
| Account of the wallet in the browser | `0xFc7A89fA8CE860f820280fE676c629ACE691a839` | |

Every operation below is one bundle transaction, sent by the bundler's own key. Unless the row says
otherwise it is an empty call from the account to itself with a 572-byte signature.

| Account | Operation | Bundler | Bundle transaction | Gas of the bundle | Gas charged to the operation |
|---|---|---|---|---|---|
| terminal | first, creates the account | Pimlico | `0x0b0f9434e8ad99739da8654e6e81ee2443d9bf063bf886ab05fefc55b46875de` | 657,264 | 669,857 |
| terminal | sends 0.0002 ETH to the address of the browser's account, which holds nothing yet | Candide | `0x5d91a20a2cfd93bc8314aba501fff4aeb5e382dfc2e293f81ce9e1a8881b5520` | 418,655 | 446,955 |
| browser | first, creates the account | Pimlico | `0x45baa3f3040fcfff144c578c2adc7581b2786dddab862318c931f6d2e3c35694` | 657,252 | 669,870 |
| browser | second | Candide | `0xe0114113c45873419f7b9d6991dbf09dfe49c149c5fbe2bfb8246b9d433c7465` | 223,295 | 271,195 |
| browser | third | Pimlico | `0xa5e55008501ec1d7751d2e5169743fcded48be3d21611710b2f1f0e23aae973c` | 234,379 | 286,537 |
| terminal | first with the EntryPoint nonce key 0 | Candide | `0x5600bad17a7f2aa71c961f4a877fe92088167ba474e1fc044a94b598a1fbdf13` | 223,259 | 271,195 |
| terminal | second with key 0 | Pimlico | `0x514ace4bc3c4783c6f1a34e47d678ca1e57e703ee041b68398c7d973380a863a` | 125,387 | 177,605 |
| browser | first with key 0 | Candide | `0x5dc72d15cc72f98f8c82fb2f2000784ed2d675d6f1cafb3111e92ff005aadea4` | 223,259 | 271,195 |
| browser | second with key 0 | Pimlico | `0xc4ffb57907a92e554025ea1ded26325fb9799346be43e665c19113cfef109a09` | 136,387 | 188,617 |

After every operation the account's key was the root the wallet computes for the next tree, and its
transaction number had grown by one. Each operation took the first of the four keys of its tree: nothing
had to be signed twice.

What the run showed beyond "it works":

* **A first operation that creates the account costs 657,000 gas**, and almost all of it is the price the
  Amsterdam rules put on new state: the clone, its storage, its deposit. It is paid once per account.
* **The steady state is 125,387 gas**, the figure of 2026-12-23 above to within the bytes of the
  signature. In the last row the account also topped up its deposit in the EntryPoint, a call with value:
  11,000 gas more.
* **A wallet library can make every operation 98,000 gas dearer without anyone noticing.** The rows at
  223,000 and 234,000 are steady-state operations. viem, by default, takes a new nonce key from the clock
  for each operation, so that operations of one account can go out in parallel. In the EntryPoint a new
  key is a new storage slot, and the account pays for it. This account's one-time keys come strictly in
  order, so it has no use for parallel operations: `toRollingAccount` now always uses key 0, and the
  second operation with it is the cheap one.
* **An account that holds nothing cannot be estimated at all.** The EntryPoint stops where the account
  should pay its prefund. The wallet checks the balance first and says so in plain words.

The same day a wallet was put back from a backup, twice: the terminal wallet into a new file, then that
one into a browser. A backup cannot say which one-time keys signed after it was made, so a restored
wallet treats every key of the transaction in hand as spent, and it refused to sign both times. The
recovery key then moved the account to the next transaction, in a plain transaction relayed by an
unrelated address, and the restored wallet signed from there. The copy that was left behind refused to
sign after that: the account had moved without it.

| Step | Transaction | Gas |
|---|---|---|
| `recover` at transaction 4, signed by the restored terminal wallet | `0x78ff5f19e71754fab9dca42514f38e2c3643fef9ba04d9de1d0671b1f8d2d0c5` | 236,440 |
| Operation 5 from the restored terminal wallet, Candide | `0x5a15690117f6438173bef5ca78ec79fa286ef0cde808919086bf80881e7640bf` | 125,279 |
| `recover` at transaction 6, signed in the browser, the same bytes the terminal gives | `0x097e24ffc5c983b023a50cdbbc9242985a6abdcdeef46177b4ea4fab361810ad` | 236,440 |
| Operation 7 from the wallet restored in the browser, Candide | `0x66fda98219e321d2bf22944bd197ad0a1d627cc56f07e53c3ac04245f510e461` | 125,327 |

A recovery carries a 3,352-byte signature in 3,460 bytes of calldata and pays the calldata floor,
15,000 + 64 x 3,460 = 236,440, the figure of the recovery of 2026-12-05.

### Conservative parameter set `ef` (26-byte hash values)

| | Address or transaction | Gas |
|---|---|---|
| Factory | `0x89f702c72bde243af3dfe1f15ecaba0988941267` | 14,580,827 to deploy, once for everybody (`0x1f3a261cfa3fb7eeb1cf9c40d6730f25e29b6417f90e68ffa5d5b732b8dee186`) |
| Implementation behind the clones | `0x293211b1c7c628E38181C1cAdc621f619c939E83` | included above |
| Account, a 130-byte clone | `0xb3C00E132f3b7AAa34701811f7eADf0Fca6179dc` | 531,462 to create (`0x4be6c481fcb8cb963d75891558875f308d9f08293f5f1ae9dcb25553c7cf93d1`) |
| First user operation | `0xb4cc0ff9b91508ec5f45b98aea70f01edca35370fa6d2810b78a40d428f5b9d0` | 350,392 |
| Second user operation | `0xae7392278f34f39d6d97948345f390f21aa19ebcc2ee77ef2d601904104fe3bd` | 154,516 |
| Direct `execute`, 990-byte signature | `0x2e305c7ce98d78e3043e43e2874dc625a4bbcb338e7623101d7975267aefdd74` | 93,080 |
| `recover` with the stateless key, 5,432-byte signature | `0x89b2cd0ff9222197d98cb1fa8681be4514e42f55d3beebaaa5309ffbcf949df4` | 369,560 |

The local tests under the Amsterdam profile gave 531,566 for creation,
and exactly 93,080 and 369,560 for the direct call and the recovery.

### The calldata floor, measured

Three plain transactions from the deployer to itself, same day:

| Calldata | Gas | Transaction |
|---|---|---|
| none | 12,000 | `0x70a045ecf1030585fafe23721144efc5374dd1b75d1dca329b352b1edd101197` |
| 1,000 zero bytes | 76,000 | `0xad879ccadf0045786aa702bc3ff6ffe594ef86f46aba61f34969be8bfbf630a1` |
| 1,000 bytes of `0x11` | 76,000 | `0x384343fb48a5155f39af7dadb729006250ce67bbed47004a21a5154f35c22a5e` |

So a transaction pays at least 64 gas per byte of calldata, zero or not. The direct `execute` above has
1,220 bytes of calldata and costs 15,000 + 64 x 1,220: it is priced by its bytes alone. The same holds for
the recovery (5,540 bytes). A user operation through the EntryPoint executes enough to stay above the floor.

## Earlier runs

Parameter set `l1` with a 24-byte randomizer, through the factory, 2026-12-03. These contracts are from
commit `bb7121c`. Two things changed after it: epochs (no difference until an account's 262,144th
transaction) and the recovery key, which was a second one-time tree with a counter then and is a stateless
FORS key now. A signer built for the `l1` parameter set still signs everyday transactions for this account, but
its recovery wallet is of the new kind and does not match the recovery root this account was created with.

| | Address or transaction | Gas |
|---|---|---|
| Factory | `0xda576f1af4b24fe68be0639897d1ae52a7f31b3c` | 14,490,409 to deploy, once for everybody |
| Implementation behind the clones | `0x0ee1e69557277d28bD2045fC2E15092c4B76B489` | included above |
| Account, a 131-byte clone | `0xfAb6ef8029F96963edD7982d7511C583727EA489` | 535,167 to create (`0x8ff34d6881cfe6459f8abc5bc5d1e8faad2478436ad8520190b55403b2743ad7`) |
| First user operation | `0xd47e096a4bf4df9b95d3b1d6ff436e2b566ebcc20a2ef66d0059826f2609ec49` | 340,651 |
| Second user operation | `0x9735284479f60441d5d5f86fdd18c197c16287e04f8b93aa408b72b9fb4ab32a` | 144,847 |

The account's code is 131 bytes and it answers `pubSeed()` and `entryPoint()` from that code. After each
operation its root equalled the root the wallet computes for the next tree. Local tests under the Amsterdam
profile predicted 536,207 for creation and 140,176 for a steady-state operation through a clone.

The factory deployment needs an explicit gas limit: it uses about 14.5 million gas, the limit per transaction is
16,777,216, and `forge script` would estimate it with the old rules.

    cast send --rpc-url <rpc> --account sepolia-deployer --gas-limit 16500000 --create $(forge inspect src/factory/RollingAccountFactory.sol:RollingAccountFactory bytecode)

After that, `FACTORY=<address>` in the environment of the script below makes the account a clone.

## The first live run, 2026-12-03

Account, deployed as a full contract: `0x4381aa64C33df62B11ADAc71367a945B698b7F47`

| Step | Gas | Transaction |
|---|---|---|
| Deployment | 10,947,194 | block 12264999 |
| First user operation (creates the account's deposit and nonce records in the EntryPoint) | 339,410 | `0x2826723bcdc3e68b32226f95c79e74d84215c46b1cce32d48c070c7d2d4f6e82` |
| Second user operation | 143,560 | `0xe93dd9300a59c1ea0432e7c950e54dce4cc40f19332748286b6f7b9d5b527b3c` |

This account was made with an earlier parameter set (16-byte randomizer, signatures 8 bytes shorter;
commit `ad4e9b0`). The randomizer is 24 bytes since, see `docs/SECURITY.md`, so the current signer does not
produce signatures this account accepts, and it refuses the old wallet files by their profile name.

## If a wallet file is lost

    signer wallet-restore wallets/hot.json hot 2 <skSeed> <chainId> <account> <nonce> <key> whole
    signer wallet-restore wallets/recovery.json recovery <skSeed> <chainId> <pubSeed>

What goes in is what `signer wallet-export <file>` prints: do that when the wallet is made, and again
once the hot wallet knows its account, and keep the output offline. A sealed wallet cannot be rebuilt
from anything else. `-` in place of `<skSeed>` asks for it without echo, so that it stays out of the shell
history.

`<nonce>` and `<key>` are the account's `keyState()`. The wallet derives its own key for that chain, that
account and that transaction number, and refuses to be restored unless the two are equal, so a mistyped
number cannot leave the tree that is really in force looking unused. At transaction 0 the check cannot
tell two accounts apart: the first key is made before the address exists.

A wallet that `wallet-info` shows as `chain none` was made before keys were bound to a chain, and its keys
come from its two seeds alone. It is restored with the word `unbound` and its public seed where the chain
and the account would stand, `unbound <pubSeed>`, and its recovery wallet with `unbound` in place of
`<chainId>`.

The last argument is the wallet's share of every tree. `whole` is right for a wallet that was never
split. A wallet that was one half of a `wallet-split` must be restored with the two numbers that command
printed, for example `2 2`: restored as `whole` it would use the leaves of the other device.

The seeds say which keys exist, not which of them have signed. A restored hot wallet treats every key of
the current tree as used and refuses to sign until the account's nonce moves, which takes one `recover`
signed by the recovery wallet. The recovery wallet has nothing to reconstruct: its key is FORS, which
signs from the seed alone.

A wallet file written before the integrity code existed is refused. `signer wallet-upgrade <file>` gives
it one; run it only on a file you know to be yours and unchanged.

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
    SEED=$(./signer/target/release/signer wallet-new wallets/hot.json hot 2 11155111)
    ./signer/target/release/signer wallet-new wallets/recovery.json recovery 11155111 $SEED

The number is the chain id, here Sepolia's. A wallet is made for one chain, and a hot wallet for one
account on it. The chain id goes into the derivation of everything the file signs with, the public seed
included, so the same secret seed restored for another chain has other keys and another address there.
The account's address goes into every tree after the first, as soon as the wallet is told it:

    ./signer/target/release/signer wallet-bind wallets/hot.json <account>

The script below does that when it has the address. Until then the wallet gives out its first key and
its public seed, which the address is computed from, and signs nothing. It records one account and
refuses any other. This is rule 17 of the ERC draft, [`ERC-DRAFT.md`](ERC-DRAFT.md); wallet files written
before it existed keep working with the keys they have and are shown by `wallet-info` as `chain none`.

`wallets/` is in `.gitignore`. Run from a terminal, `wallet-new` asks for a password and seals the secret
seed with it (scrypt, ChaCha20-Poly1305); with `SIGNER_PASSWORD` or `SIGNER_PASSWORD_FILE` set it uses
that; with neither it warns and leaves the seed in the clear, which is for tests. `wallet-seal <file>`
seals an existing file. The recovery file belongs on a different machine from the hot one.

What the wallet does to keep a one-time key from signing twice:

* it writes its state, and flushes it, before a signature leaves the process;
* it returns the stored signature for a message it has already signed;
* its state carries an integrity code keyed by the secret, so a file edited by hand or damaged is refused,
  and so is a file that carries none;
* an operating system lock keeps two signer processes from using one wallet at the same moment. It ends
  with the process, so there is never a stale lock to delete;
* if the account is ahead of the wallet by more than its own signatures explain, it stops and says so.
  That happens after a recovery, and it would also happen if a copy of the file signed elsewhere.
  `wallet-adopt <file> <chainNonce>` continues after you have confirmed which it was;
* given the key in force as a last argument, `wallet-sign` refuses unless it is the key the wallet
  derives. Given the chain id and the account after it, it refuses unless they are the ones the wallet
  is for. The script below passes all three.

Two devices: `signer wallet-split wallets/hot.json wallets/second.json` gives the upper half of the leaves
of every tree to the new file and keeps the lower half. It prints which leaves each file owns; write that
down with the seeds, because restoring a lost half needs it. With 4-leaf trees each device then has two
different messages per transaction, and the two can sign at the same moment without ever choosing the
same key. A plain copy of the file gives no such guarantee and must not be used to sign.

The wallet writes its file before it prints a signature, so a crash can waste a one-time key but never
reuse one. Do not copy a wallet file and sign from both copies.

## 2. Dry run on a local fork (no funds needed)

    anvil --fork-url https://ethereum-sepolia-rpc.publicnode.com --port 8546

In another shell, with the first of anvil's built-in test keys:

    HOT_WALLET=wallets/hot.json RECOVERY_WALLET=wallets/recovery.json \
    forge script script/Demo4337.s.sol --rpc-url http://127.0.0.1:8546 --broadcast --gas-estimate-multiplier 400 \
      --private-key 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80

Without the multiplier the script's own run passes and the `handleOps` transaction it then sends fails:
`forge script` gives it about 215,000 gas, less than the limits the operation declares.

A dry run spends leaf 0 of tree 0 in `wallets/hot.json`, and ties the file to the account the fork gave
it. Make fresh wallets for the live run.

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

That script is its own bundler. `tools/bundler_op.py` sends an operation of a deployed account through
somebody else's:

    python tools/bundler_op.py <account> wallets/hot.json            the bundler's gas figures, nothing signed
    python tools/bundler_op.py <account> wallets/hot.json --send     sign and submit

Bundlers simulate validation under the rules of ERC-7562. The account reads and writes only its own
storage during validation, which those rules allow, and two public bundlers accepted its operations (table
above). How much of ERC-7562 each of them enforces on a public endpoint cannot be seen from outside.

The dry run on a fork is still useful for catching mistakes in the flow, but its gas figures are not the
live network's.
