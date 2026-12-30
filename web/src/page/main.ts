import { type Address, type Hex, bytesToHex, formatEther, formatGwei, hexToBytes, isAddress, parseEther } from 'viem'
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
function element<K extends keyof HTMLElementTagNameMap>(tag: K, className: string, text = '') {
  const el = document.createElement(tag)
  el.className = className
  el.textContent = text
  return el
}
/** An amount for a readout: eight decimals, cut and not rounded up. The exact figure goes in the title. */
function eth(el: HTMLElement, wei: bigint) {
  const [whole = '0', fraction = ''] = formatEther(wei).split('.')
  const cut = fraction.slice(0, 8).replace(/0+$/, '')
  const text = cut ? `${whole}.${cut}` : whole
  el.textContent = wei > 0n && text === '0' ? 'under 0.00000001' : text
  el.title = `${formatEther(wei)} ETH`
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
let waiting = false
let empty = false

async function refresh() {
  if (!account || !wallet) return
  const { client } = sepoliaClients()
  const [state, balance, deposit, status] = await Promise.all([
    account.getKeyState(),
    client.getBalance({ address: account.address }),
    client.readContract({ abi: entryPoint07Abi, address: entryPoint07Address, functionName: 'balanceOf', args: [account.address] }),
    wallet.status(),
  ])
  eth($('balance'), balance)
  // What a transaction reserves for gas and does not use stays with the EntryPoint, in the account's name.
  eth($('deposit'), deposit)
  $('deployed').textContent = state.deployed ? 'Deployed' : 'Not yet'
  $('deployed-note').textContent = state.deployed ? 'a 130-byte clone' : 'the first transaction creates it'
  $('nonce').textContent = state.nonce.toString()
  $('keys-nonce').textContent = state.nonce.toString()
  $('key').textContent = state.root.slice(0, 2 + 2 * core.hashLen)
  // Keys recorded for an earlier transaction number are gone with their tree.
  const used = status.nonce === state.nonce ? status.used : 0
  // A restored wallet does not know which keys of this transaction have signed: it waits for the next.
  waiting = status.restored && status.nonce === state.nonce
  $('keys').textContent = waiting
    ? `Waiting for transaction ${state.nonce + 1n}`
    : `Transaction ${state.nonce}: ${status.capacity - used} of ${status.capacity} unused`
  // One cell per key: struck when it has signed, marked when it is the one the next signature takes.
  $('cells').replaceChildren(
    ...Array.from({ length: status.capacity }, (_, i) =>
      element('span', `cell ${waiting ? 'unknown' : i < used ? 'spent' : i === used ? 'next' : ''}`, String(i + 1)),
    ),
  )
  show('keys-hint', !waiting)
  show('restored', waiting)
  show('send-wait', waiting)
  if (!waiting) show('recovery', false)
  $('restored-nonce').textContent = state.nonce.toString()
  $('restored-next').textContent = (state.nonce + 1n).toString()
  empty = balance === 0n
  $<HTMLButtonElement>('send-button').disabled = busy || waiting || empty
  show('fund', empty)
  show('send-empty', empty && !waiting)
}

// While the account is empty the page looks for the funds itself, so that nobody has to guess when
// to press Refresh. It stops as soon as something has arrived, and does nothing in a hidden tab.
setInterval(() => {
  if (empty && !busy && document.visibilityState === 'visible') refresh().catch(() => undefined)
}, 8000)

/** A button that puts `text` on the clipboard and says so for a moment. */
function copyButton(label: string, text: string) {
  const button = element('button', 'plain', label)
  button.type = 'button'
  button.addEventListener('click', async () => {
    await navigator.clipboard.writeText(text)
    button.textContent = 'Copied'
    setTimeout(() => (button.textContent = label), 1500)
  })
  return button
}

/** Sign a recovery and show its calls. Nothing is sent from here: the account has no key that pays. */
async function onRecover() {
  if (!account) return
  show('error', false)
  const recovery = await account.signRecovery()
  $('recovery-count').textContent = `The recovery key has now signed ${recovery.signed} of the ${recovery.budget} messages it signs at full strength.`
  $('recovery-calls').replaceChildren(
    ...recovery.calls.map((call) => {
      const item = element('li', '')
      const bytes = (call.data.length - 2) / 2
      const buttons = element('div', 'actions')
      buttons.append(copyButton('Copy address', call.to), copyButton(`Copy data, ${bytes.toLocaleString('en-US')} bytes`, call.data))
      item.append(element('b', '', call.what), element('code', '', `to ${call.to}`), element('code', '', `data ${short(call.data, 26, 16)}`), buttons)
      return item
    }),
  )
  show('recovery')
}

/** The signature as a bar drawn to scale, one part per field, and the same parts named underneath. */
function anatomy(height: number) {
  const total = core.signatureLength(height)
  const path = height * core.hashLen
  const chains = total - 4 - core.rhoLen - path
  const parts: [string, number, string][] = [
    ['index', 4, 'which of the keys signed'],
    ['randomizer', core.rhoLen, 'makes the digits of the message add up to the fixed sum'],
    ['chains', chains, `${chains / core.hashLen} chain values of ${core.hashLen} bytes`],
    ['path', path, `${height} hashes of ${core.hashLen} bytes up to the key in force`],
  ]
  $('sig-bytes').textContent = String(total)
  $('sig-note').textContent = `Made by one of the ${1 << height} one-time keys of a transaction. A Falcon-512 signature takes 666 bytes, an ML-DSA-44 one 2,420.`
  $('anatomy').replaceChildren(
    ...parts.map(([name, bytes]) => {
      const bar = element('i', `part-${name}`)
      bar.style.flexGrow = String(bytes)
      return bar
    }),
  )
  $('anatomy-legend').replaceChildren(
    ...parts.map(([name, bytes, what]) => {
      const item = element('li', '')
      item.append(element('i', `part-${name}`), element('b', '', `${bytes} B`), element('small', '', what))
      return item
    }),
  )
  show('signature')
}

async function open() {
  wallet = await Wallet.open(core, store)
  show('loading', false)
  show('create', !wallet)
  for (const id of ['account', 'keys-section', 'send', 'details']) show(id, !!wallet)
  anatomy(wallet?.height ?? 2)
  if (!wallet) return

  const { client } = sepoliaClients()
  account = await toRollingAccount({ client, wallet, factoryAddress: SEPOLIA.factory })
  // Shown whole. Where it does not fit on one line it breaks in the middle, into two halves.
  $('address').replaceChildren(account.address.slice(0, 22), document.createElement('wbr'), account.address.slice(22))
  $<HTMLAnchorElement>('address-link').href = explorer('address', account.address)
  $('profile').textContent = core.profile
  $('pub-seed').textContent = bytesToHex(wallet.pubSeed)
  $('recovery-key').textContent = bytesToHex(wallet.recoveryKey())
  $('made-for').textContent =
    wallet.chainId === undefined
      ? 'No chain in particular: this wallet is older than the rule. Keep it on Sepolia, with this account.'
      : `Sepolia (chain ${wallet.chainId}) and this account. The same seeds have other keys on any other chain.`
  link($<HTMLAnchorElement>('factory'), 'address', SEPOLIA.factory)
  link($<HTMLAnchorElement>('entry-point'), 'address', entryPoint07Address)
  await refresh()
}

function line(tag: string, text: string, kind: 'ok' | 'bad' = 'ok', href?: string) {
  const li = element('li', kind)
  const body = element('span', '', text)
  if (href) {
    const a = element('a', '', 'Open the transaction')
    a.href = href
    a.target = '_blank'
    a.rel = 'noopener'
    body.append(' ', a)
  }
  li.append(element('span', 'tag', tag), body)
  $('log').append(li)
}

function describe(step: Step) {
  switch (step.step) {
    case 'prepared':
      return line(
        'Estimate',
        `Up to ${formatEther(step.prefund)} ETH at ${formatGwei(step.maxFeePerGas)} gwei, by the bundler` +
          (step.deploys ? '. This first transaction also creates the account.' : '.'),
      )
    case 'signed':
      // The key is spent from this moment, whatever happens to the transaction: show it struck now,
      // while the block is awaited. Once the transaction lands these keys are gone with their tree.
      refresh().catch(() => undefined)
      return line(
        'Sign',
        `${step.signatureBytes} bytes in ${step.milliseconds} ms, with one-time key ${step.keyNumber} of transaction ${step.transactionNumber}. ` +
          `${step.keysLeft} left for signing it again.`,
      )
    case 'sent':
      return line('Send', `Accepted by the bundler as ${short(step.userOpHash)}. Waiting for a block…`)
    case 'included':
      return line(
        'Include',
        step.success
          ? `${step.gasUsed.toLocaleString('en-US')} gas, ${formatEther(step.cost)} ETH.`
          : 'Included, but the inner call reverted. The key rolled all the same: the signature was public.',
        step.success ? 'ok' : 'bad',
        explorer('tx', step.transactionHash),
      )
    case 'rolled':
      return line(
        'Roll',
        `The account now holds the key of transaction ${step.transactionNumber}: ${step.key.slice(0, 2 + 2 * core.hashLen)}. ` +
          `That transaction has ${1 << (wallet?.height ?? 2)} fresh one-time keys of its own. The ones above are gone with their tree.`,
      )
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
    line('Stop', 'Nothing more was sent. The reason is in the message below.', 'bad')
  } finally {
    busy = false
    $<HTMLButtonElement>('send-button').disabled = waiting || empty
    await refresh().catch(fail)
  }
}

$('create-button').addEventListener('click', async () => {
  show('error', false)
  try {
    await Wallet.create(core, store, { chainId: SEPOLIA.chain.id })
    await open()
  } catch (error) {
    fail(error)
  }
})
$<HTMLInputElement>('restore-file').addEventListener('change', async (event) => {
  const input = event.target as HTMLInputElement
  const picked = input.files?.[0]
  input.value = ''
  if (!picked) return
  show('error', false)
  try {
    let backup: unknown
    try {
      backup = JSON.parse(await picked.text())
    } catch {
      throw new Error('That file is not a backup of a rolling-xmss wallet.')
    }
    const { client } = sepoliaClients()
    // The backup is read for its seeds. The chain says where the account is and which key it holds.
    // A backup made for another chain comes back with the keys its seeds have on Sepolia, which are others.
    await Wallet.restore(
      core,
      store,
      backup,
      async (w) => {
        const at = await (await toRollingAccount({ client, wallet: w, factoryAddress: SEPOLIA.factory })).getKeyState()
        return { nonce: at.nonce, key: hexToBytes(at.root) }
      },
      { chainId: SEPOLIA.chain.id },
    )
    await open()
  } catch (error) {
    fail(error)
  }
})
$('recover').addEventListener('click', () => onRecover().catch(fail))
$('send-form').addEventListener('submit', onSend)
$('refresh').addEventListener('click', () => refresh().catch(fail))
$('copy').addEventListener('click', async () => {
  if (!account) return
  await navigator.clipboard.writeText(account.address)
  $('copy').textContent = 'Copied'
  setTimeout(() => ($('copy').textContent = 'Copy address'), 1500)
})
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
