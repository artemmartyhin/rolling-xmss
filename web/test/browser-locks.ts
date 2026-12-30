// Two browsing contexts of one origin sign different messages at the same moment. Run in a browser:
//
//   node build.mjs locktest, then serve build/locktest/ and open index.html
//
// The page opens itself a second time in a frame. Both use the same IndexedDB record and the same Web
// Lock, as two tabs would. Each asks for signatures of its own messages for transaction 0, all at once.
// A tree of height 3 has eight keys; eight different messages must get eight different keys, and a
// ninth must be refused. The result is written to the page and to `window.result`.
import { loadCore } from '../src/core'
import { IndexedDbStore, Wallet } from '../src/wallet'

const HEIGHT = 3
const framed = window.parent !== window
const message = (n: number) => new Uint8Array(32).fill(n)
const store = new IndexedDbStore('lock-test', 'rolling-xmss-lock-test')

async function signAll(wallet: Wallet, first: number, count: number) {
  return Promise.all(
    Array.from({ length: count }, (_, i) =>
      wallet.sign(0n, message(first + i)).then(
        (s) => ({ msg: first + i, slot: s.slot as number | null }),
        () => ({ msg: first + i, slot: null as number | null }),
      ),
    ),
  )
}

async function main() {
  const core = await loadCore(fetch('rolling_xmss_core.wasm'))
  if (framed) {
    window.addEventListener('message', async (event) => {
      if (event.data !== 'go') return
      const wallet = (await Wallet.open(core, store))!
      window.parent.postMessage({ frame: await signAll(wallet, 100, 5) }, location.origin)
    })
    window.parent.postMessage('ready', location.origin)
    return
  }
  await store.erase()
  const wallet = await Wallet.create(core, store, { chainId: 11155111, height: HEIGHT })
  await wallet.bind(`0x${'aa'.repeat(20)}`)
  const frame = document.createElement('iframe')
  frame.src = location.href
  const ready = new Promise<void>((resolve) =>
    window.addEventListener('message', (e) => e.data === 'ready' && resolve()),
  )
  const fromFrame = new Promise<{ msg: number; slot: number | null }[]>((resolve) =>
    window.addEventListener('message', (e) => e.data?.frame && resolve(e.data.frame)),
  )
  document.body.append(frame)
  await ready
  frame.contentWindow!.postMessage('go', location.origin)
  // Nine requests for eight keys: five from the frame, four from here.
  const [mine, theirs] = await Promise.all([signAll(wallet, 1, 4), fromFrame])
  const all = [...mine, ...theirs]
  const slots = all.map((r) => r.slot).filter((s): s is number => s !== null)
  const status = await wallet.status()
  const result = {
    signed: slots.length,
    refused: all.length - slots.length,
    distinctKeys: new Set(slots).size,
    recorded: status.used,
    ok: slots.length === 8 && new Set(slots).size === 8 && all.length - slots.length === 1 && status.used === 8,
    here: mine,
    frame: theirs,
  }
  ;(window as unknown as { result: unknown }).result = result
  document.getElementById('out')!.textContent = JSON.stringify(result, null, 2)
  await store.erase()
}
main().catch((error) => {
  ;(window as unknown as { result: unknown }).result = { ok: false, error: String(error) }
  document.getElementById('out')!.textContent = String(error)
})
