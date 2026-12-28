// The rule a one-time key lives by: no key signs two different messages, whatever the page does.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { MemoryStore, Wallet, WalletError } from '../src/wallet'
import { core, filled, hex } from './helpers'

/** Seeds that are plainly not secret, so that a run can be repeated. */
function counter() {
  let n = 0
  return (len: number) => filled(len, ++n)
}
const msg = (n: number) => filled(32, n)

async function fresh() {
  const c = await core()
  const store = new MemoryStore()
  const wallet = await Wallet.create(c, store, { random: counter() })
  return { c, store, wallet }
}

test('a message signed again gives the same signature and spends nothing', async () => {
  const { c, store, wallet } = await fresh()
  const a = await wallet.sign(0n, msg(1))
  const saves = store.saves
  const b = await wallet.sign(0n, msg(1))
  assert.deepEqual([a.slot, a.spent, b.slot, b.spent], [0, true, 0, false])
  assert.equal(hex(a.signature), hex(b.signature))
  assert.equal(store.saves, saves, 'nothing was written for the repeat')
  assert.ok(c.verify(wallet.pubSeed, wallet.height, 0n, wallet.root(0n), msg(1), a.signature))
})

test('different messages for one transaction take different keys, and the tree runs out', async () => {
  const { c, wallet } = await fresh()
  const leaves = new Set<string>()
  for (let i = 0; i < wallet.capacity; i++) {
    const s = await wallet.sign(0n, msg(10 + i))
    assert.equal(s.slot, i)
    leaves.add(hex(s.signature.slice(0, 4)))
    assert.ok(c.verify(wallet.pubSeed, wallet.height, 0n, wallet.root(0n), msg(10 + i), s.signature))
  }
  assert.equal(leaves.size, wallet.capacity)
  await assert.rejects(wallet.sign(0n, msg(99)), /all 4 one-time keys/)
  // a message already signed is still available
  assert.equal((await wallet.sign(0n, msg(11))).slot, 1)
})

test('two tabs asked at the same moment never share a key', async () => {
  const { c, store, wallet } = await fresh()
  const other = (await Wallet.open(c, store))!
  const results = await Promise.all([
    wallet.sign(0n, msg(1)),
    other.sign(0n, msg(2)),
    wallet.sign(0n, msg(3)),
    other.sign(0n, msg(1)),
  ])
  assert.deepEqual(
    results.map((r) => r.slot),
    [0, 1, 2, 0],
  )
  assert.equal(hex(results[0]!.signature), hex(results[3]!.signature))
  assert.deepEqual(await other.status(), { nonce: 0n, used: 3, capacity: 4, restored: false })
})

test('a write that fails leaves no signature and no spent key', async () => {
  const { store, wallet } = await fresh()
  store.failNextSave = true
  await assert.rejects(wallet.sign(0n, msg(1)), /storage refused/)
  assert.equal((await wallet.status()).used, 0)
  const s = await wallet.sign(0n, msg(2))
  assert.equal(s.slot, 0, 'the key of the failed attempt was never released, so it is still unused')
})

test('the wallet follows the chain by one, and reports anything else', async () => {
  const { wallet } = await fresh()
  await wallet.sign(0n, msg(1))
  const next = await wallet.sign(1n, msg(2))
  assert.deepEqual([next.slot, next.spent], [0, true])
  assert.equal((await wallet.status()).nonce, 1n)
  await assert.rejects(wallet.sign(0n, msg(3)), /already signed for 1/)
  await assert.rejects(wallet.sign(3n, msg(3)), /Something else signed/)
  await wallet.adopt(3n)
  assert.equal((await wallet.sign(3n, msg(3))).slot, 0)
  // the chain moved although nothing was signed for the current number
  await wallet.adopt(5n)
  await assert.rejects(wallet.sign(6n, msg(4)), /Something else signed/)
})

test('a key on chain that is not the wallet\'s own stops the signer', async () => {
  const { wallet } = await fresh()
  const mine = wallet.root(0n)
  assert.equal((await wallet.sign(0n, msg(1), mine)).slot, 0)
  const padded = new Uint8Array(32)
  padded.set(mine)
  assert.equal((await wallet.sign(0n, msg(1), padded)).spent, false)
  const foreign = mine.slice()
  foreign[0] = foreign[0]! ^ 1
  await assert.rejects(wallet.sign(0n, msg(2), foreign), /recovered to another key/)
  assert.equal((await wallet.status()).used, 1, 'the refused request spent nothing')
})

test('the recovery key signs the same message the same way and counts the different ones', async () => {
  const { c, wallet } = await fresh()
  const a = await wallet.signRecovery(msg(1))
  const b = await wallet.signRecovery(msg(1))
  assert.equal(hex(a.signature), hex(b.signature))
  assert.equal(b.count, 1)
  assert.equal(a.signature.length, c.recoverySignatureLength)
  for (let i = 2; i <= c.recoveryBudget; i++) await wallet.signRecovery(msg(i))
  await assert.rejects(wallet.signRecovery(msg(200)), /full strength/)
})

test('a wallet is not overwritten, and one of another parameter set is refused', async () => {
  const { c, store } = await fresh()
  await assert.rejects(Wallet.create(c, store), WalletError)
  const file = (await store.load())!
  await store.save({ ...file, profile: 'other/N20' })
  await assert.rejects(Wallet.open(c, store), /parameter set/)
})

/** The chain as a restore sees it: the account at transaction `nonce`, holding the key `wallet` derives. */
const chainAt = (nonce: bigint) => async (w: Wallet) => ({ nonce, key: w.root(nonce) })

test('a restored wallet does not sign for the transaction in hand, and signs for the next', async () => {
  const { c, wallet } = await fresh()
  // The original signs for transaction 5 after the backup is made: the backup knows nothing of it.
  await wallet.adopt(5n)
  const backup = await wallet.backup()
  const original = await wallet.sign(5n, msg(1))

  const store = new MemoryStore()
  const restored = await Wallet.restore(c, store, JSON.parse(JSON.stringify(backup)), chainAt(5n))
  assert.deepEqual(await restored.status(), { nonce: 5n, used: 4, capacity: 4, restored: true })
  await assert.rejects(restored.sign(5n, msg(2)), /restored from a backup/)
  // not even the message the original signed: the backup does not say which key or randomizer it took
  await assert.rejects(restored.sign(5n, msg(1)), /restored from a backup/)

  // the account moves to 6, and there the restored wallet is the original one
  const s = await restored.sign(6n, msg(3))
  assert.equal(s.slot, 0)
  assert.ok(c.verify(restored.pubSeed, restored.height, 6n, restored.root(6n), msg(3), s.signature))
  assert.equal((await restored.status()).restored, false)
  await wallet.sign(6n, msg(3)).then((o) => assert.equal(hex(o.signature), hex(s.signature)))
  assert.notEqual(hex(original.signature), hex(s.signature))
})

test('a restore is refused for another account, a damaged file or a store that holds a wallet', async () => {
  const { c, store, wallet } = await fresh()
  const backup = await wallet.backup()
  const empty = () => new MemoryStore()

  // the chain holds a key these seeds do not give for that number
  await assert.rejects(
    Wallet.restore(c, empty(), backup, async (w) => ({ nonce: 3n, key: w.root(4n) })),
    /not the one this backup gives for transaction 3/,
  )
  await assert.rejects(Wallet.restore(c, empty(), { ...backup, hotSeed: 'zz' }, chainAt(0n)), /damaged/)
  await assert.rejects(Wallet.restore(c, empty(), { ...backup, profile: 'other' }, chainAt(0n)), /parameter set/)
  await assert.rejects(Wallet.restore(c, empty(), { ...backup, height: 99 }, chainAt(0n)), /height/)
  for (const junk of [null, 'text', 7, {}, { version: 2 }, { version: 1, profile: c.profile }]) {
    await assert.rejects(Wallet.restore(c, empty(), junk, chainAt(0n)), /not a backup/)
  }
  // a wallet that is there is never overwritten
  await assert.rejects(Wallet.restore(c, store, backup, chainAt(0n)), /will not be overwritten/)
  assert.equal(hex((await Wallet.open(c, store))!.pubSeed), hex(wallet.pubSeed))
})

test('a restored wallet keeps what the recovery key had signed, and its recovery signature is the same', async () => {
  const { c, wallet } = await fresh()
  const first = await wallet.signRecovery(msg(7))
  const restored = await Wallet.restore(c, new MemoryStore(), await wallet.backup(), chainAt(0n))
  const again = await restored.signRecovery(msg(7))
  assert.equal(again.count, 1, 'the same message is not counted twice')
  assert.equal(hex(again.signature), hex(first.signature))
  assert.equal((await restored.signRecovery(msg(8))).count, 2)
})
