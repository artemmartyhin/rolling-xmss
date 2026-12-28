import { type Address, type Hex, bytesToHex, formatEther, formatGwei, isAddress, parseEther } from 'viem'
import { entryPoint07Abi, entryPoint07Address } from 'viem/account-abstraction'
import { type RollingAccount, toRollingAccount } from '../account'
import { type Core, loadCore } from '../core'
import { type BundlerName, SEPOLIA, sepoliaClients } from '../network'
import { type Step, send } from '../send'
import { IndexedDbStore, Wallet } from '../wallet'

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T
const show = (id: string, visible = true) => ($(id).hidden = !visible)
const explorer = (kind: 'address' | 'tx', value: string) => `${SEPOLIA.explorer}/${kind}/${value}`
const short = (hex: string, head = 10, tail = 8) => (hex.length > head + tail + 1 ? `${hex.slice(0, head)}…${hex.slice(-tail)}` : hex)

function link(el: HTMLAnchorElement, kind: 'address' | 'tx', value: string, text = value) {
  el.href = explorer(kind, value)
  el.textContent = text
}
function fail(error: unknown) {
  const message = error instanceof Error ? (('shortMessage' in error && (error.shortMessage as string)) || error.message) : String(error)
  $('error').textContent = message
  show('error')
  console.error(error)
}

const store = new IndexedDbStore()
let core: Core
let wallet: Wallet | undefined
let account: RollingAccount | undefined
let busy = false

async function refresh() {
  if (!account || !wallet) return
  const { client } = sepoliaClients()
  const [state, balance, deposit, status] = await Promise.all([
    account.getKeyState(),
    client.getBalance({ address: account.address }),
    client.readContract({ abi: entryPoint07Abi, address: entryPoint07Address, functionName: 'balanceOf', args: [account.address] }),
    wallet.status(),
  ])
  $('balance').textContent = `${formatEther(balance)} ETH`
  // What a transaction reserves for gas and does not use stays with the EntryPoint, in the account's name.
  $('deposit').textContent = `${formatEther(deposit)} ETH held by the EntryPoint`
  $('deployed').textContent = state.deployed ? 'deployed' : 'not yet: the first transaction creates it'
  $('nonce').textContent = state.nonce.toString()
  $('key').textContent = state.root.slice(0, 2 + 2 * core.hashLen)
  // Keys recorded for an earlier transaction number are gone with their tree.
  const used = status.nonce === state.nonce ? status.used : 0
  $('keys').textContent = `${status.capacity - used} of ${status.capacity} unused`
  show('fund', balance === 0n)
}

async function open() {
  wallet = await Wallet.open(core, store)
  show('loading', false)
  show('create', !wallet)
  for (const id of ['account', 'send', 'details']) show(id, !!wallet)
  if (!wallet) return

  const { client } = sepoliaClients()
  account = await toRollingAccount({ client, wallet, factoryAddress: SEPOLIA.factory })
  link($<HTMLAnchorElement>('address'), 'address', account.address)
  $('profile').textContent = core.profile
  $('sig-size').textContent = `${core.signatureLength(wallet.height)} bytes, from a tree of ${wallet.capacity} one-time keys per transaction`
  $('pub-seed').textContent = bytesToHex(wallet.pubSeed)
  $('recovery-key').textContent = bytesToHex(wallet.recoveryKey())
  link($<HTMLAnchorElement>('factory'), 'address', SEPOLIA.factory)
  link($<HTMLAnchorElement>('entry-point'), 'address', entryPoint07Address, `${entryPoint07Address} (ERC-4337 v0.7)`)
  await refresh()
}

function line(text: string, kind: 'ok' | 'bad' | '' = 'ok', href?: string) {
  const li = document.createElement('li')
  if (kind) li.className = kind
  li.textContent = text
  if (href) {
    const a = document.createElement('a')
    a.href = href
    a.target = '_blank'
    a.rel = 'noopener'
    a.textContent = ' view'
    li.append(a)
  }
  $('log').append(li)
}

function describe(step: Step) {
  switch (step.step) {
    case 'prepared':
      return line(
        `Bundler estimate: up to ${formatEther(step.prefund)} ETH at ${formatGwei(step.maxFeePerGas)} gwei` +
          (step.deploys ? '. This first transaction also creates the account.' : '.'),
      )
    case 'signed':
      return line(
        `Signed in ${step.milliseconds} ms with one-time key ${step.keyNumber} of transaction ${step.transactionNumber}: ` +
          `${step.signatureBytes} bytes. ${step.keysLeft} left for replacing this transaction.`,
      )
    case 'sent':
      return line(`Accepted by the bundler: ${short(step.userOpHash)}. Waiting for a block…`)
    case 'included':
      return line(
        step.success
          ? `Included. ${step.gasUsed.toLocaleString('en-US')} gas, ${formatEther(step.cost)} ETH.`
          : 'Included, but the inner call reverted. The key rolled all the same: the signature was public.',
        step.success ? 'ok' : 'bad',
        explorer('tx', step.transactionHash),
      )
    case 'rolled':
      return line(`The key rolled. The account now holds the key of transaction ${step.transactionNumber}: ${step.key.slice(0, 2 + 2 * core.hashLen)}.`)
  }
}

async function onSend(event: Event) {
  event.preventDefault()
  if (busy || !account) return
  show('error', false)
  const to = $<HTMLInputElement>('to').value.trim()
  const amount = $<HTMLInputElement>('amount').value.trim() || '0'
  if (to && !isAddress(to)) return fail(new Error('That is not an address.'))
  let value: bigint
  try {
    value = parseEther(amount)
  } catch {
    return fail(new Error('That is not an amount.'))
  }
  busy = true
  $<HTMLButtonElement>('send-button').disabled = true
  $('log').replaceChildren()
  try {
    const bundler = $<HTMLSelectElement>('bundler').value as BundlerName
    const { client, bundlerClient } = sepoliaClients(bundler)
    const calls = [{ to: (to || account.address) as Address, value, data: '0x' as Hex }]
    await send(account, bundlerClient, calls, describe, () => client.getBalance({ address: account!.address }))
  } catch (error) {
    fail(error)
    line('Stopped. See the message below.', 'bad')
  } finally {
    busy = false
    $<HTMLButtonElement>('send-button').disabled = false
    await refresh().catch(fail)
  }
}

$('create-button').addEventListener('click', async () => {
  show('error', false)
  try {
    await Wallet.create(core, store)
    await open()
  } catch (error) {
    fail(error)
  }
})
$('send-form').addEventListener('submit', onSend)
$('refresh').addEventListener('click', () => refresh().catch(fail))
$('copy').addEventListener('click', () => account && navigator.clipboard.writeText(account.address))
$('backup').addEventListener('click', async () => {
  if (!wallet) return
  const blob = new Blob([JSON.stringify(await wallet.backup(), null, 2)], { type: 'application/json' })
  const a = document.createElement('a')
  a.href = URL.createObjectURL(blob)
  a.download = 'rolling-xmss-sepolia-wallet.json'
  a.click()
  URL.revokeObjectURL(a.href)
})
$('erase').addEventListener('click', async () => {
  const button = $<HTMLButtonElement>('erase')
  // Two clicks, not a dialog: the second one within five seconds erases.
  if (button.dataset.armed !== 'yes') {
    button.dataset.armed = 'yes'
    button.textContent = 'Click again to erase for good'
    setTimeout(() => {
      button.dataset.armed = ''
      button.textContent = 'Erase this wallet'
    }, 5000)
    return
  }
  await store.erase()
  location.reload()
})

loadCore(fetch('rolling_xmss_core.wasm'))
  .then((c) => {
    core = c
    if (core.profile !== SEPOLIA.profile) throw new Error(`The signer is built for ${core.profile}, the accounts on Sepolia for ${SEPOLIA.profile}.`)
    return open()
  })
  .catch((error) => {
    show('loading', false)
    fail(error)
  })
