# rolling-xmss in a browser

The account of this repository as something a person can open: a page that makes a wallet in the tab,
shows the account's address on Sepolia and sends its transactions through a public ERC-4337 bundler.
Nothing is installed and there is no server: the page is static files.

**Open it: [artemmartyhin.github.io/rolling-xmss](https://artemmartyhin.github.io/rolling-xmss/).** A new
account holds nothing, so it needs a little Sepolia ETH from a faucet before its first transaction.

Test network only. The seeds are stored in the browser without a password and the contracts are not
audited.

It has run on Sepolia from a terminal and from the page in Chrome, through the public endpoints of
Pimlico and Candide: [docs/TESTNET.md](../docs/TESTNET.md), "From a browser tab". The first operation of
an account, which creates it, took 657,252 gas there, and a steady-state one 125,387.

## What is here

| | |
|---|---|
| `core/` | The signing code of [`signer/`](../signer), compiled to WebAssembly (37 kB). It includes the signer's own `ts.rs`, `fors.rs` and `ts_params.rs` by path, so nothing is implemented twice and the parameter set follows `tools/profile.py`. No files, no randomness, no state |
| `src/core.ts` | Loads that module |
| `src/wallet.ts` | Which one-time key has signed what. The record is stored, and confirmed stored, before a signature is made |
| `src/account.ts` | `toRollingAccount`: the account as a [viem](https://viem.sh) smart account, usable with any viem bundler client |
| `src/send.ts` | One transaction from the calls to the receipt |
| `src/page/` | The page |
| `scripts/sepolia.ts` | The same from a terminal |
| `test/` | The module against the command line signer, the wallet's rules, and `browser-locks.ts`: two windows of one site asking for signatures at the same moment |

## One-time keys in a browser

A hash-based one-time key must never sign two different messages. The command line signer of the
repository enforces that with a state file, a lock and a flush to disk. A browser needs the same three
things in its own terms:

* **The record comes first.** `Wallet.sign` writes which key signs which message, waits for the write
  to be durable, and only then asks the module for the signature. If the tab dies in between, a key is
  wasted, never used twice. The write is an IndexedDB transaction with `durability: "strict"`, and the
  signature waits for its `complete` event.
* **Two tabs.** Every signature is made under a lock of the Web Locks API shared by all tabs of the
  origin, and the state is read again inside the lock, never taken from memory. A browser without that
  API is refused.
* **The same message twice.** Asking again for a message already signed returns the same signature, with
  the randomizer that was stored for it, and spends nothing.

A backup put back is a fourth case. A backup holds the seeds and the state as it was when the file was
saved. What it says about spent keys may be out of date, so `Wallet.restore` reads it for the seeds only
and treats every key of the transaction in hand as spent, as the command line signer's `wallet-restore`
does. It also asks the chain which key the account holds and refuses a backup that does not give that
key. The restored wallet signs again from the next transaction: when a pending one lands, or when the
recovery key moves the account there. `account.signRecovery()` signs that move and returns calldata that
any address can send, and the page shows it with a button to copy it. The account has no key that could
pay for that transaction itself, so somebody's ordinary address has to send it.

The chain and the account are a fifth. The message a key signs contains the chain id and the account's
address, so a one-time key that existed on two chains, or for two accounts, would sign twice with no
record to notice it. `Wallet.create` takes a chain id and derives everything from the seeds and that id,
the public seed included. `toRollingAccount` tells the wallet the address the factory computes, and every
key after the first tree is derived for that address. The wallet refuses a client on another chain and
a second account, and a backup restored for another chain is another wallet there, with another address.
The derivation is the command line signer's, compiled into the module. A wallet stored by an earlier
version of the page keeps its keys and its account, and its backup comes back as the same wallet.

A tree has four keys, so a transaction can be signed again with other fees three times. The wallet
follows the account's transaction number by one step at a time and reports anything else: a key on chain
that it does not derive, or a number that moved without it.

`test/browser-locks.ts` runs the second point in a real browser. A page and a frame of the same origin
share one stored wallet with a tree of eight keys and ask, at the same moment, for signatures of nine
different messages. In Chrome eight were signed, each with a key of its own, and the ninth was refused.

What none of this prevents is a copy of the stored state used somewhere else while the original is
still in use. The backup the page offers holds both seeds in the clear and is for restoring a lost
wallet, not for running two.

## Where the page is served from

CI builds the page from the commit and publishes it to GitHub Pages, from `main` only and only after
every job of the workflow has passed. Its content security policy allows the page's own script and
module, one Sepolia node and the two bundlers, and nothing else: no fonts, no analytics, no other host.

Each browser has a wallet of its own: the seeds are drawn in the tab and never leave it, so nobody else
can send from an account made there. A `github.io` address has one more limit worth knowing. Browser
storage belongs to the host name, and all project pages of one GitHub user share a host name, so any
other page published under it could read the stored seeds. A wallet for real funds would need a host
name of its own, and a password on the seeds.

## Using the account from viem

```ts
import { createPublicClient, http } from 'viem'
import { createBundlerClient } from 'viem/account-abstraction'
import { sepolia } from 'viem/chains'
import { IndexedDbStore, Wallet, loadCore, toRollingAccount } from './src'

const core = await loadCore(fetch('rolling_xmss_core.wasm'))
const store = new IndexedDbStore()
const wallet = (await Wallet.open(core, store)) ?? (await Wallet.create(core, store, { chainId: sepolia.id }))

const client = createPublicClient({ chain: sepolia, transport: http() })
const account = await toRollingAccount({ client, wallet, factoryAddress })
const bundlerClient = createBundlerClient({ client, transport: http(bundlerUrl) })
```

Two things differ from an account with an ECDSA owner, and `src/send.ts` shows both:

* Sign once, after gas and fees are settled. Each change of an operation after signing is a different
  message and takes another one-time key. Prepare the operation, call `account.signUserOperation` on the
  result, and send exactly that.
* The account has no `signMessage` and no `signTypedData`, on purpose: a signature over an off-chain
  message would spend a key that no transaction retires.

Three things a bundler client does by default do not fit this account, and `toRollingAccount` handles
them:

* **Verification gas.** A bundler cannot estimate it: it simulates with a placeholder signature, and the
  verifier turns a wrong signature away at its first check. The account states its own verification gas
  and the bundler estimates the rest.
* **The EntryPoint's nonce key.** viem takes a new key from the clock for every operation, so that
  operations can be sent in parallel. A new key is a new storage slot in the EntryPoint, and on Sepolia
  that made a steady-state operation cost 223,259 gas instead of 125,387. One-time keys come strictly in
  order, so the account always uses key 0.
* **An empty account.** The EntryPoint's simulation stops where the account should pay its prefund, and
  the error says nothing a person can act on. `send` reads the balance first.

## Build and test

    rustup target add wasm32-unknown-unknown
    cargo build --release --manifest-path ../signer/Cargo.toml     the tests compare against this signer
    npm ci
    npm run core        the WebAssembly module
    npm run check       types
    npm test            the module against the command line signer, and the wallet's rules
    npm run build       the page, into dist/

    node build.mjs scripts && node build/scripts/sepolia.mjs <wallet file>            estimate, nothing signed
    node build.mjs scripts && node build/scripts/sepolia.mjs <wallet file> --send     sign and send
    node build.mjs locktest                                                           then serve build/locktest/ and open it

The script takes `--bundler pimlico|candide`, and `--to <address> --value <ether>` for a transfer instead
of the empty call. With `--restore <backup file>` it makes the wallet file from a backup, and with
`--recover <out file>` it signs a recovery and writes the calls to send, sending nothing itself.

The tests check that a root, a signature and a recovery signature made by the module are byte for byte
those of the command line signer for the same seeds, and that a wallet's keys are the ones that signer
derives for the wallet's chain and account.
