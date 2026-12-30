// The WebAssembly module against the command line signer it was built from: same seeds, same bytes.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { bytes, core, filled, hex, signer } from './helpers'

const HEIGHT = 2

test('roots and signatures are those of the command line signer', async () => {
  const c = await core()
  const sk = filled(32, 0x11)
  const ps = filled(c.seedLen, 0x22)
  for (const nonce of [0n, 1n, 7n]) {
    const root = c.root(sk, ps, HEIGHT, nonce)
    assert.equal(hex(root), signer('ts-root', hex(sk), hex(ps), HEIGHT, nonce).slice(0, 2 + 2 * c.hashLen))
    for (const slot of [0, 3]) {
      const msg = filled(32, 0x30 + Number(nonce) + slot)
      const rho = c.rho(sk, ps, HEIGHT, nonce, slot, msg)
      const sig = c.sign(sk, ps, HEIGHT, nonce, slot, msg, rho)
      const leaf = Number(nonce) * (1 << HEIGHT) + slot
      assert.equal(hex(sig), signer('ts-sign', hex(sk), hex(ps), HEIGHT, leaf, hex(msg)))
      assert.equal(sig.length, c.signatureLength(HEIGHT))
      assert.ok(c.verify(ps, HEIGHT, nonce, root, msg, sig))
      assert.ok(!c.verify(ps, HEIGHT, nonce, root, filled(32, 0xee), sig))
    }
  }
})

test('the recovery key and its signature are those of the command line signer', async () => {
  const c = await core()
  const sk = filled(32, 0x44)
  const ps = filled(c.seedLen, 0x22)
  const msg = filled(32, 0x55)
  assert.equal(hex(c.recoveryKey(sk, ps)), signer('fors-pk', hex(sk), hex(ps)).slice(0, 2 + 2 * c.hashLen))
  const sig = c.recoverySign(sk, ps, msg)
  assert.equal(sig.length, c.recoverySignatureLength)
  assert.equal(hex(sig), signer('fors-sign', hex(sk), hex(ps), hex(msg)))
})

test('the secrets of a chain and of an account are those of the command line signer', async () => {
  const c = await core()
  const sk = filled(32, 0x11)
  const account = filled(20, 0x66)
  for (const chainId of [1n, 11155111n, (1n << 32n) + 1n]) {
    const [chainSecret, pubSeed, accountSecret] = signer('ts-chain', hex(sk), chainId, hex(account)).split(/\s+/)
    const mine = c.chainSecret(sk, chainId)
    assert.equal(hex(mine), chainSecret)
    assert.equal(hex(c.chainPubSeed(mine)), pubSeed)
    assert.equal(hex(c.accountSecret(mine, account)), accountSecret)
  }
  assert.notEqual(hex(c.chainSecret(sk, 1n)), hex(c.chainSecret(sk, 2n)))
  assert.throws(() => c.chainSecret(sk, 0n), /not a chain id/)
  assert.throws(() => c.chainSecret(sk, 1n << 64n), /not a chain id/)
  assert.throws(() => c.accountSecret(c.chainSecret(sk, 1n), account.slice(1)), /expected 20 bytes/)
})

test('the module refuses what the signer refuses, and wrong sizes', async () => {
  const c = await core()
  const sk = filled(32, 0x11)
  const ps = filled(c.seedLen, 0x22)
  const msg = filled(32, 0x33)
  assert.throws(() => c.rho(sk, ps, HEIGHT, 0n, 4, msg), /refused/)
  assert.throws(() => c.root(sk, ps, c.maxHeight + 1, 0n), /refused/)
  assert.throws(() => c.root(sk.slice(1), ps, HEIGHT, 0n), /expected 32 bytes/)
  const rho = c.rho(sk, ps, HEIGHT, 0n, 0, msg)
  assert.throws(() => c.sign(sk, ps, HEIGHT, 0n, 1, msg, rho), /refused/)
  assert.match(c.profile, /^\w+\/N\d+\//)
  assert.equal(bytes('0x00ff').length, 2)
})
