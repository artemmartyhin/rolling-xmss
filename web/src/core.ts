/**
 * The signing code of the repository's signer, as a WebAssembly module (web/core).
 *
 * It keeps no state and draws no randomness. Seeds come from the caller, and so does the decision which
 * one-time key signs what: see wallet.ts, which records that decision before it asks for a signature.
 */

export type Bytes = Uint8Array

export interface Core {
  /** Name and sizes of the parameter set the module was built for, e.g. "l1/N16/S16/R24/C32/T314/L20". */
  readonly profile: string
  /** Bytes of a hash value: a root, a recovery key. */
  readonly hashLen: number
  readonly seedLen: number
  readonly rhoLen: number
  /** Tallest tree the signer handles. */
  readonly maxHeight: number
  /** Different messages the recovery key signs at full strength. */
  readonly recoveryBudget: number
  /** Bytes of a signature for trees of this height. */
  signatureLength(height: number): number
  readonly recoverySignatureLength: number

  /** Root of the tree that signs transaction `nonce`. */
  root(sk: Bytes, pubSeed: Bytes, height: number, nonce: bigint): Bytes
  /** Randomizer for `msg` under key `slot` of transaction `nonce`. */
  rho(sk: Bytes, pubSeed: Bytes, height: number, nonce: bigint, slot: number, msg: Bytes): Bytes
  /** Signature of `msg` by key `slot` of transaction `nonce`, with the randomizer `rho` gave for it. */
  sign(sk: Bytes, pubSeed: Bytes, height: number, nonce: bigint, slot: number, msg: Bytes, rho: Bytes): Bytes
  /** What the account checks. */
  verify(pubSeed: Bytes, height: number, nonce: bigint, root: Bytes, msg: Bytes, sig: Bytes): boolean
  recoveryKey(sk: Bytes, pubSeed: Bytes): Bytes
  recoverySign(sk: Bytes, pubSeed: Bytes, msg: Bytes): Bytes

  /** The secret a wallet uses on a chain, from the secret seed it keeps. Every chain has its own. */
  chainSecret(sk: Bytes, chainId: bigint): Bytes
  /** The public seed of the account a wallet has on a chain, from its hot secret for that chain. */
  chainPubSeed(chainSecret: Bytes): Bytes
  /** The secret behind every tree after the first, for the account at `account` (20 bytes). */
  accountSecret(chainSecret: Bytes, account: Bytes): Bytes
}

type Exports = {
  memory: WebAssembly.Memory
  rx_size(which: number): number
  rx_profile(out: number, cap: number): number
  rx_alloc(len: number): number
  rx_free(ptr: number, len: number): void
  rx_root(sk: number, ps: number, height: number, nonce: bigint, out: number): number
  rx_rho(sk: number, ps: number, height: number, nonce: bigint, slot: number, msg: number, out: number): number
  rx_sign(
    sk: number,
    ps: number,
    height: number,
    nonce: bigint,
    slot: number,
    msg: number,
    rho: number,
    out: number,
  ): number
  rx_verify(ps: number, height: number, nonce: bigint, root: number, msg: number, sig: number, len: number): number
  rx_recovery_key(sk: number, ps: number, out: number): number
  rx_recovery_sign(sk: number, ps: number, msg: number, out: number): number
  rx_chain_secret(sk: number, chainId: bigint, out: number): number
  rx_chain_pub_seed(chainSk: number, out: number): number
  rx_account_secret(chainSk: number, account: number, out: number): number
}

/** Instantiate the module from its bytes (`rolling_xmss_core.wasm`). It imports nothing. */
export async function loadCore(wasm: BufferSource | Response | Promise<Response>): Promise<Core> {
  const source = await wasm
  const { instance } =
    source instanceof Response
      ? await WebAssembly.instantiate(await source.arrayBuffer(), {})
      : await WebAssembly.instantiate(source, {})
  const x = instance.exports as unknown as Exports

  const hashLen = x.rx_size(0)
  const seedLen = x.rx_size(1)
  const rhoLen = x.rx_size(2)
  const fixedLen = x.rx_size(3)
  const recoverySignatureLength = x.rx_size(4)
  const maxHeight = x.rx_size(5)
  const recoveryBudget = x.rx_size(6)

  /**
   * Run `fn` with the inputs copied into the module and room for `outLen` bytes of result. Every
   * buffer is wiped when it is given back, whether `fn` returned or threw: some of them hold a seed.
   */
  function call(inputs: [Bytes, number, string][], outLen: number, fn: (ptrs: number[], out: number) => number) {
    const held: [number, number][] = []
    try {
      const ptrs = inputs.map(([bytes, len, name]) => {
        if (bytes.length !== len) throw new Error(`${name}: expected ${len} bytes, got ${bytes.length}`)
        const p = x.rx_alloc(len)
        held.push([p, len])
        new Uint8Array(x.memory.buffer, p, len).set(bytes)
        return p
      })
      const out = x.rx_alloc(outLen)
      held.push([out, outLen])
      const written = fn(ptrs, out)
      // The view is taken after the call: growing the memory detaches earlier ones.
      return { written, bytes: new Uint8Array(x.memory.buffer, out, outLen).slice(0, written) }
    } finally {
      for (const [p, len] of held) x.rx_free(p, len)
    }
  }
  function need(written: number, what: string) {
    if (written === 0) throw new Error(`the signer refused: ${what}`)
  }

  const profileBytes = call([], 64, (_, out) => x.rx_profile(out, 64)).bytes
  const profile = new TextDecoder().decode(profileBytes)

  return {
    profile,
    hashLen,
    seedLen,
    rhoLen,
    maxHeight,
    recoveryBudget,
    recoverySignatureLength,
    signatureLength: (height) => fixedLen + hashLen * height,

    root(sk, pubSeed, height, nonce) {
      const r = call(
        [
          [sk, 32, 'secret seed'],
          [pubSeed, seedLen, 'public seed'],
        ],
        hashLen,
        ([s, p], out) => x.rx_root(s!, p!, height, nonce, out),
      )
      need(r.written, `no tree for transaction ${nonce} at height ${height}`)
      return r.bytes
    },

    rho(sk, pubSeed, height, nonce, slot, msg) {
      const r = call(
        [
          [sk, 32, 'secret seed'],
          [pubSeed, seedLen, 'public seed'],
          [msg, 32, 'message'],
        ],
        rhoLen,
        ([s, p, m], out) => x.rx_rho(s!, p!, height, nonce, slot, m!, out),
      )
      need(r.written, `no randomizer for key ${slot} of transaction ${nonce}`)
      return r.bytes
    },

    sign(sk, pubSeed, height, nonce, slot, msg, rho) {
      const r = call(
        [
          [sk, 32, 'secret seed'],
          [pubSeed, seedLen, 'public seed'],
          [msg, 32, 'message'],
          [rho, rhoLen, 'randomizer'],
        ],
        fixedLen + hashLen * height,
        ([s, p, m, h], out) => x.rx_sign(s!, p!, height, nonce, slot, m!, h!, out),
      )
      need(r.written, `key ${slot} of transaction ${nonce} cannot sign this message with this randomizer`)
      return r.bytes
    },

    verify(pubSeed, height, nonce, root, msg, sig) {
      if (pubSeed.length !== seedLen || root.length !== hashLen || msg.length !== 32) return false
      return (
        call(
          [
            [pubSeed, seedLen, 'public seed'],
            [root, hashLen, 'root'],
            [msg, 32, 'message'],
            [sig, sig.length, 'signature'],
          ],
          0,
          ([p, r, m, s]) => x.rx_verify(p!, height, nonce, r!, m!, s!, sig.length),
        ).written === 1
      )
    },

    recoveryKey(sk, pubSeed) {
      return call(
        [
          [sk, 32, 'secret seed'],
          [pubSeed, seedLen, 'public seed'],
        ],
        hashLen,
        ([s, p], out) => x.rx_recovery_key(s!, p!, out),
      ).bytes
    },

    recoverySign(sk, pubSeed, msg) {
      return call(
        [
          [sk, 32, 'secret seed'],
          [pubSeed, seedLen, 'public seed'],
          [msg, 32, 'message'],
        ],
        recoverySignatureLength,
        ([s, p, m], out) => x.rx_recovery_sign(s!, p!, m!, out),
      ).bytes
    },

    chainSecret(sk, chainId) {
      if (chainId <= 0n || chainId >= 1n << 64n) throw new Error(`${chainId} is not a chain id this signer handles`)
      return call([[sk, 32, 'secret seed']], 32, ([s], out) => x.rx_chain_secret(s!, chainId, out)).bytes
    },

    chainPubSeed(chainSecret) {
      return call([[chainSecret, 32, 'secret of the chain']], seedLen, ([s], out) => x.rx_chain_pub_seed(s!, out)).bytes
    },

    accountSecret(chainSecret, account) {
      return call(
        [
          [chainSecret, 32, 'secret of the chain'],
          [account, 20, 'account address'],
        ],
        32,
        ([s, a], out) => x.rx_account_secret(s!, a!, out),
      ).bytes
    },
  }
}
