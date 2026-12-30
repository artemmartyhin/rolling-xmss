// The account on Sepolia through a public bundler, from a terminal.
//
//   node build.mjs scripts && node build/scripts/sepolia.mjs <wallet file> [--bundler pimlico|candide] [--to <address>] [--value <ether>] [--send]
//   ... <wallet file> --restore <backup file>     make the wallet file from a backup, if it is not there
//   ... <wallet file> --recover <out file>        sign a recovery and write its calls there; sends nothing
//
// Without --send it creates the wallet file if there is none, prints the account's address and asks the
// bundler to estimate one operation, which signs nothing. With --send it signs and sends that operation:
// by default a call to the account itself with no value and no data. The account pays, so it needs
// Sepolia ETH.
import { readFileSync, writeFileSync } from 'node:fs'
import { type Address, formatEther, formatGwei, hexToBytes, keccak256, parseEther, toHex } from 'viem'
import { readContract } from 'viem/actions'
import { rollingAccountAbi, rollingAccountFactoryAbi, toRollingAccount, userOpDigest } from '../src/account'
import { loadCore } from '../src/core'
import { type BundlerName, SEPOLIA, sepoliaClients } from '../src/network'
import { Wallet } from '../src/wallet'
import { FileStore } from './file-store'

const args = process.argv.slice(2)
const path = args.find((a) => !a.startsWith('--'))
if (!path) throw new Error('usage: sepolia.mjs <wallet file> [--bundler pimlico|candide] [--to <address>] [--value <ether>] [--send]')
const flag = (name: string) => args.includes(`--${name}`)
const option = (name: string) => (args.includes(`--${name}`) ? args[args.indexOf(`--${name}`) + 1] : undefined)
const bundler = (option('bundler') ?? 'pimlico') as BundlerName

const core = await loadCore(readFileSync('core/target/wasm32-unknown-unknown/release/rolling_xmss_core.wasm'))
if (core.profile !== SEPOLIA.profile) throw new Error(`the signer is built for ${core.profile}, the factory for ${SEPOLIA.profile}`)
const store = new FileStore(path)
const { client, bundlerClient } = sepoliaClients(bundler)
const backup = option('restore')
let wallet = await Wallet.open(core, store)
if (!wallet && backup) {
  // The backup is read for its seeds. The chain says where the account is and which key it holds.
  wallet = await Wallet.restore(
    core,
    store,
    JSON.parse(readFileSync(backup, 'utf8')),
    async (w) => {
      const at = await (await toRollingAccount({ client, wallet: w, factoryAddress: SEPOLIA.factory })).getKeyState()
      return { nonce: at.nonce, key: hexToBytes(at.root) }
    },
    { chainId: SEPOLIA.chain.id },
  )
  console.log('restored     ', 'from', backup)
}
wallet ??= await Wallet.create(core, store, { chainId: SEPOLIA.chain.id })

const account = await toRollingAccount({ client, wallet, factoryAddress: SEPOLIA.factory })
const state = await account.getKeyState()
const balance = await client.getBalance({ address: account.address })
console.log('account      ', account.address)
console.log('keys made for', wallet.chainId === undefined ? 'no chain in particular: a wallet from before keys were bound to one' : `chain ${wallet.chainId} and this account`)
console.log('deployed     ', state.deployed, '| transaction number', state.nonce, '| key', state.root.slice(0, 34))
console.log('balance      ', formatEther(balance), 'ETH')
const before = await wallet.status()
if (before.restored && before.nonce === state.nonce) {
  console.log('wallet       ', `restored: the keys of transaction ${before.nonce} count as spent. It signs again from transaction ${before.nonce + 1n}`)
}

const out = option('recover')
if (out) {
  const recovery = await account.signRecovery()
  writeFileSync(out, JSON.stringify(recovery.calls, null, 2) + '\n')
  console.log('recovery     ', `signed for transaction ${recovery.transactionNumber}, ${recovery.signed} of ${recovery.budget} recovery signatures used`)
  for (const call of recovery.calls) console.log('  send to    ', call.to, `| ${(call.data.length - 2) / 2} bytes of data | ${call.what}`)
  console.log('calls        ', 'written to', out, '| any address can send them')
  process.exit(0)
}

// The digest computed here against the one the deployed code computes.
const implementation = await readContract(client, {
  abi: rollingAccountFactoryAbi,
  address: SEPOLIA.factory,
  functionName: 'implementation',
})
const [h, r] = [keccak256(toHex('some user operation')), keccak256(toHex('some root'))]
const onChain = await readContract(client, {
  abi: rollingAccountAbi,
  address: implementation,
  functionName: 'userOpDigest',
  args: [h, r],
})
if (onChain !== userOpDigest(h, r)) throw new Error('userOpDigest differs from the deployed account')
console.log('digest       ', 'matches the deployed account')

const calls = [{ to: (option('to') ?? account.address) as Address, value: parseEther(option('value') ?? '0'), data: '0x' as const }]
if (balance === 0n) {
  console.log('\nthe account holds nothing: a bundler cannot estimate an operation the account could not pay for.')
  console.log('Send it a little Sepolia ETH and run this again.')
  process.exit(0)
}
const prepared = await bundlerClient.prepareUserOperation({ account, calls })
const gas = prepared.preVerificationGas + prepared.verificationGasLimit + prepared.callGasLimit
const needs = gas * prepared.maxFeePerGas + calls[0]!.value
console.log('bundler      ', bundler, '| estimate accepted')
console.log('gas limits   ', `preVerification ${prepared.preVerificationGas}, verification ${prepared.verificationGasLimit}, call ${prepared.callGasLimit}`)
console.log('fee          ', formatGwei(prepared.maxFeePerGas), 'gwei max |', 'prefund', formatEther(gas * prepared.maxFeePerGas), 'ETH')
console.log('signature    ', (prepared.signature.length - 2) / 2, 'bytes in the signature field')

if (!flag('send')) {
  console.log('\nnothing was signed. Fund the account and pass --send to sign and send this operation.')
  process.exit(0)
}
// Checked before signing: an operation the bundler turns away has still cost a one-time key.
if (balance < needs) {
  throw new Error(`the account holds ${formatEther(balance)} ETH and this operation needs up to ${formatEther(needs)}`)
}
// The prepared operation carries the placeholder signature. The real one is made here, once, and the
// operation is sent as it stands: with `account` given, viem would keep the placeholder.
const signature = await account.signUserOperation(prepared)
const hash = await bundlerClient.sendUserOperation({ ...prepared, signature, entryPointAddress: account.entryPoint.address })
console.log('user op      ', hash)
const receipt = await bundlerClient.waitForUserOperationReceipt({ hash, timeout: 180_000 })
console.log('success      ', receipt.success, '| gas used', receipt.actualGasUsed, '| cost', formatEther(receipt.actualGasCost), 'ETH')
console.log('transaction  ', `${SEPOLIA.explorer}/tx/${receipt.receipt.transactionHash}`)
const after = await account.getKeyState()
console.log('now          ', 'transaction number', after.nonce, '| key', after.root.slice(0, 34))
const status = await wallet.status()
console.log('wallet       ', `signed for transaction ${status.nonce}, ${status.used} of ${status.capacity} keys used`)
