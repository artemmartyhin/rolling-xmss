/**
 * The stateful part of a wallet: which one-time key has signed what.
 *
 * It follows `signer/src/wallet.rs`, the wallet of the command line signer, and keeps its rule: the
 * record of a signature is stored, durably, BEFORE the signature exists. If the page dies in between,
 * a key is wasted, never used twice.
 *
 * Transaction number n of the account is signed by tree n. The keys of that tree are a budget for
 * signing DIFFERENT messages for the same n: raising a fee, replacing a transaction. Asking again for
 * a message already signed returns the same signature and spends nothing.
 *
 * What a browser adds to the problem, and what is done about it here:
 *   - two tabs. Every signature is made inside `Store.exclusive`, and the state is read again inside
 *     it, never taken from memory: a second tab sees what the first one recorded.
 *   - storage that reports success before the data is on disk. `Store.save` must resolve only when the
 *     state is durable; see IndexedDbStore.
 *
 * A wallet belongs to one chain and to one account on it. The chain id goes into the derivation of
 * everything it signs with, and the account's address into every tree after the first, exactly as in
 * the command line signer: the same seeds used for another chain or another account have other keys
 * there. The first tree, the public seed and the recovery key cannot take the address in, because the
 * address is computed from them. A wallet stored before this was so (version 1) keeps the keys it has,
 * which come from its seeds alone, and has to stay with the one account on the one chain it was made for.
 *
 * A backup put back is read for its seeds only. What it says about which keys have signed may be out
 * of date, so `Wallet.restore` treats every key of the transaction in hand as spent, as the command
 * line signer does: the wallet signs again once the account has moved to the next transaction.
 *
 * What nothing here can prevent: a copy of the stored state used to sign a different message for the
 * same transaction number while the original is still in use. And the seeds are stored in the clear:
 * this is a wallet for a test network.
 */
import type { Bytes, Core } from './core'

export interface WalletFile {
  /** 1: the keys come from the seeds alone. 2: they are made for `chainId`, and after the first tree for `account`. */
  version: 1 | 2
  /** Parameter set the keys were made for. Signing with another one would produce garbage. */
  profile: string
  height: number
  /** Secret seed of the hot keys, hex. */
  hotSeed: string
  /** Secret seed of the recovery key, hex. */
  recoverySeed: string
  /**
   * Public seed of the account, hex. Shared by the hot keys and the recovery key. In version 2 it is
   * derived from the hot seed and the chain id, and the copy here must equal what they give.
   */
  pubSeed: string
  /** Version 2: the chain the keys are made for. */
  chainId?: number
  /**
   * Version 2: the account the wallet signs for, `0x` and 40 lower-case hex digits. Recorded once,
   * before the first signature.
   */
  account?: string
  /** Transaction number the entries of `signed` belong to, decimal. */
  nonce: string
  /**
   * Messages signed for transaction `nonce` and the randomizer of each. Position = key inside the tree.
   * In a restored wallet every key of the transaction it was restored at holds `UNKNOWN` instead.
   */
  signed: { msg: string; rho: string }[]
  /** Every different message the recovery key has signed. */
  recoverySigned: string[]
}

export interface Store {
  /** Run `fn` while no other tab, window or worker of this origin can run one for the same wallet. */
  exclusive<T>(fn: () => Promise<T>): Promise<T>
  load(): Promise<WalletFile | undefined>
  /** Must resolve only once the state would survive the browser being killed. */
  save(file: WalletFile): Promise<void>
}

export class WalletError extends Error {
  override name = 'WalletError'
}

/** In place of a message: this key may have signed something before the state was lost. */
const UNKNOWN = 'unknown'

const hex = (b: Bytes) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')
function unhex(s: string, len: number, what: string): Bytes {
  if (!/^[0-9a-f]*$/.test(s) || s.length !== 2 * len) throw new WalletError(`stored ${what} is damaged`)
  return Uint8Array.from({ length: len }, (_, i) => parseInt(s.slice(2 * i, 2 * i + 2), 16))
}
const same = (a: Bytes, b: Bytes) => a.length === b.length && a.every((x, i) => x === b[i])
const isChainId = (id: unknown): id is number => Number.isSafeInteger(id) && (id as number) > 0
const isAccount = (a: unknown): a is string => typeof a === 'string' && /^0x[0-9a-f]{40}$/.test(a)
/** A key as the account stores it: left-aligned in 32 bytes. */
const word = (key: Bytes) => Uint8Array.from({ length: 32 }, (_, i) => key[i] ?? 0)

export interface Signed {
  signature: Bytes
  /** Key of the tree that signed: 0 for the first message of a transaction number. */
  slot: number
  /** Whether this call used a key that had not signed before. */
  spent: boolean
}

export class Wallet {
  /** The account this wallet signs for, once it is recorded. */
  private boundTo: string | undefined
  /** Secret behind every tree after the first: made for `boundTo`. */
  private accountSecret: Bytes | undefined
  /** While a backup is being put back: the state that is not in the store yet. */
  private pending: WalletFile | undefined

  private constructor(
    readonly core: Core,
    private readonly store: Store,
    readonly height: number,
    /** The chain the keys are made for. Undefined in a wallet whose keys come from its seeds alone. */
    readonly chainId: number | undefined,
    readonly pubSeed: Bytes,
    /** What `hotSeed` and `recoverySeed` hold in the stored state, to tell one wallet from another. */
    private readonly seeds: string,
    /** The hot seed's secret for the chain, or the hot seed itself without a chain. Behind the first tree. */
    private readonly hotSecret: Bytes,
    private readonly recoverySecret: Bytes,
  ) {}

  /** The account this wallet signs for: undefined until `bind`, and always in a wallet without a chain. */
  get account(): string | undefined {
    return this.boundTo
  }

  /** Keys a tree has: the different messages that can be signed for one transaction number. */
  get capacity(): number {
    return 1 << this.height
  }

  /** Make a wallet for chain `chainId` with fresh seeds. Refuses if the store already holds one. */
  static async create(
    core: Core,
    store: Store,
    options: { chainId: number; height?: number; random?: (length: number) => Bytes },
  ): Promise<Wallet> {
    const height = options.height ?? 2
    if (!Number.isInteger(height) || height < 0 || height > core.maxHeight) {
      throw new WalletError(`tree height must be between 0 and ${core.maxHeight}`)
    }
    if (!isChainId(options?.chainId)) throw new WalletError('a wallet is made for one chain: it needs the chain id')
    const random = options.random ?? ((n: number) => crypto.getRandomValues(new Uint8Array(n)))
    const hotSeed = random(32)
    const file: WalletFile = {
      version: 2,
      profile: core.profile,
      height,
      hotSeed: hex(hotSeed),
      recoverySeed: hex(random(32)),
      pubSeed: hex(core.chainPubSeed(core.chainSecret(hotSeed, BigInt(options.chainId)))),
      chainId: options.chainId,
      nonce: '0',
      signed: [],
      recoverySigned: [],
    }
    return store.exclusive(async () => {
      if (await store.load()) throw new WalletError('there is a wallet here already; it will not be overwritten')
      await store.save(file)
      return Wallet.from(core, store, file)
    })
  }

  /**
   * Put a backup back, into a store that holds no wallet.
   *
   * The seeds say which keys exist, not which of them have signed since the backup was made. The only
   * safe reading is that every key of the transaction in hand has: the wallet comes back unable to sign
   * for it, and signs again when the account is at the next transaction, because a pending transaction
   * landed or because the recovery key moved it there (`signRecovery`).
   *
   * `chainOf` is asked for the account's transaction number and the key in force, for the wallet these
   * seeds give. The wallet derives its own key for that number and refuses unless the two are equal,
   * so that a backup of another account, or of an account since moved to somebody else's key, is not
   * taken for a working wallet. It is also where the wallet learns its account: `toRollingAccount`
   * calls `bind`.
   *
   * A backup of a wallet made for a chain is put back for that chain, or for `options.chainId` if that
   * is given. On another chain the same seeds have other keys and another account, and the account
   * recorded in the backup is not carried over. A backup of version 1 names no chain and comes back as
   * it was, with the keys its account already holds.
   */
  static async restore(
    core: Core,
    store: Store,
    backup: unknown,
    chainOf: (wallet: Wallet) => Promise<{ nonce: bigint; key: Bytes }>,
    options: { chainId?: number } = {},
  ): Promise<Wallet> {
    const b = backup as Partial<WalletFile> | null
    const versioned = typeof b === 'object' && b !== null && (b.version === 1 || b.version === 2)
    if (!versioned || typeof b.profile !== 'string') {
      throw new WalletError('this is not a backup of a rolling-xmss wallet')
    }
    for (const field of ['hotSeed', 'recoverySeed', 'pubSeed'] as const) {
      if (typeof b[field] !== 'string') throw new WalletError('this is not a backup of a rolling-xmss wallet')
    }
    const file: WalletFile = {
      version: b.version as 1 | 2,
      profile: b.profile,
      height: b.height as number,
      hotSeed: b.hotSeed as string,
      recoverySeed: b.recoverySeed as string,
      pubSeed: b.pubSeed as string,
      nonce: '0',
      signed: [],
      // What the recovery key had signed by the time of the backup: at least that much is used up.
      recoverySigned: Array.isArray(b.recoverySigned) ? b.recoverySigned.filter((m) => /^[0-9a-f]{64}$/.test(String(m))) : [],
    }
    if (file.version === 2) {
      if (!isChainId(b.chainId)) throw new WalletError('this backup does not say which chain its keys are for')
      if (options.chainId !== undefined && !isChainId(options.chainId)) throw new WalletError('that is not a chain id')
      file.chainId = options.chainId ?? b.chainId
      if (file.chainId === b.chainId) {
        if (isAccount(b.account)) file.account = b.account
      } else {
        // Other keys on the other chain, starting with the public seed, and the recovery key of that
        // chain has signed nothing yet.
        const seed = unhex(file.hotSeed, 32, 'secret seed')
        file.pubSeed = hex(core.chainPubSeed(core.chainSecret(seed, BigInt(file.chainId))))
        file.recoverySigned = []
      }
    }
    const wallet = Wallet.from(core, store, file)
    wallet.pending = file
    const chain = await chainOf(wallet)
    if (!same(word(chain.key), word(wallet.root(chain.nonce)))) {
      throw new WalletError(
        `the key in force on chain is not the one this backup gives for transaction ${chain.nonce}: another account, or the account was moved to a key of somebody else`,
      )
    }
    file.nonce = chain.nonce.toString()
    file.signed = Array.from({ length: wallet.capacity }, () => ({ msg: UNKNOWN, rho: '' }))
    return store.exclusive(async () => {
      if (await store.load()) throw new WalletError('there is a wallet here already; it will not be overwritten')
      await store.save(file)
      wallet.pending = undefined
      return wallet
    })
  }

  /** The wallet in the store, or undefined if there is none. */
  static async open(core: Core, store: Store): Promise<Wallet | undefined> {
    const file = await store.load()
    return file && Wallet.from(core, store, file)
  }

  private static from(core: Core, store: Store, file: WalletFile): Wallet {
    if (file.version !== 1 && file.version !== 2) throw new WalletError(`unknown wallet format ${file.version}`)
    if (file.profile !== core.profile) {
      throw new WalletError(`this wallet was made for parameter set ${file.profile}, the signer is ${core.profile}`)
    }
    if (!Number.isInteger(file.height) || file.height < 0 || file.height > core.maxHeight) {
      throw new WalletError('stored tree height is damaged')
    }
    const pubSeed = unhex(file.pubSeed, core.seedLen, 'public seed')
    let hot = unhex(file.hotSeed, 32, 'secret seed')
    let recovery = unhex(file.recoverySeed, 32, 'recovery seed')
    if (file.version === 1) {
      if (file.chainId !== undefined || file.account !== undefined) {
        throw new WalletError('the stored wallet names a chain or an account, and its format has neither')
      }
    } else {
      if (!isChainId(file.chainId)) throw new WalletError('stored chain id is damaged')
      if (file.account !== undefined && !isAccount(file.account)) throw new WalletError('stored account is damaged')
      hot = core.chainSecret(hot, BigInt(file.chainId))
      recovery = core.chainSecret(recovery, BigInt(file.chainId))
      if (!same(pubSeed, core.chainPubSeed(hot))) {
        throw new WalletError('the stored public seed is not the one the seed gives for its chain: the wallet is damaged')
      }
    }
    const wallet = new Wallet(core, store, file.height, file.chainId, pubSeed, `${file.hotSeed}|${file.recoverySeed}`, hot, recovery)
    wallet.take(file.account)
    return wallet
  }

  /** Remember the account, and with it the secret of every tree after the first. */
  private take(account: string | undefined) {
    if (account === undefined || this.boundTo === account) return
    this.boundTo = account
    this.accountSecret = this.core.accountSecret(this.hotSecret, unhex(account.slice(2), 20, 'account'))
  }

  /**
   * Record the account this wallet signs for. It happens once and before the first signature: the
   * record of what was signed is the record of one account on one chain, and every tree after the
   * first is made for that account. `toRollingAccount` calls it with the address it computes.
   *
   * A wallet whose keys come from its seeds alone has nothing to record, and the call does nothing.
   */
  async bind(account: string): Promise<void> {
    if (this.chainId === undefined) return
    const wanted = account.toLowerCase()
    if (!isAccount(wanted)) throw new WalletError('an account is an address: 20 bytes of hex')
    const record = (file: WalletFile) => {
      if (file.account !== undefined && file.account !== wanted) {
        throw new WalletError(
          `this wallet signs for account ${file.account}. A one-time key signs for one account: make another wallet for ${wanted}`,
        )
      }
      const changed = file.account === undefined
      file.account = wanted
      return changed
    }
    if (this.pending) record(this.pending)
    else {
      await this.store.exclusive(async () => {
        const file = await this.read()
        if (record(file)) await this.store.save(file)
      })
    }
    this.take(wanted)
  }

  /** The secret behind the tree of transaction `nonce`. */
  private secretOf(nonce: bigint): Bytes {
    if (this.chainId === undefined || nonce === 0n) return this.hotSecret
    if (!this.accountSecret) {
      throw new WalletError(
        'this wallet does not know its account yet: every key after the first tree is made for one account. Call bind with its address',
      )
    }
    return this.accountSecret
  }

  /** Root of the tree that signs transaction `nonce`: the key the account must hold at that number. */
  root(nonce: bigint): Bytes {
    return this.core.root(this.secretOf(nonce), this.pubSeed, this.height, nonce)
  }

  recoveryKey(): Bytes {
    return this.core.recoveryKey(this.recoverySecret, this.pubSeed)
  }

  /**
   * Transaction number the wallet last signed for, and how many of its keys have signed. `restored`
   * says that the keys of that number count as spent because the wallet was put back from a backup.
   */
  async status(): Promise<{ nonce: bigint; used: number; capacity: number; restored: boolean }> {
    const file = await this.read()
    const restored = file.signed.length > 0 && file.signed.every((s) => s.msg === UNKNOWN)
    return { nonce: BigInt(file.nonce), used: file.signed.length, capacity: this.capacity, restored }
  }

  /**
   * Sign `msg` for the account's transaction number `chainNonce`.
   *
   * `chainKey` is the key the account holds on chain (`keyState()`). If it is given and is not the key
   * this wallet derives for that number, the wallet refuses: somebody installed a key of their own.
   */
  async sign(chainNonce: bigint, msg: Bytes, chainKey?: Bytes): Promise<Signed> {
    if (msg.length !== 32) throw new WalletError('a message is 32 bytes')
    return this.store.exclusive(async () => {
      const file = await this.read()
      if (this.chainId !== undefined && file.account === undefined) {
        throw new WalletError('this wallet does not know its account yet, and it signs for one account only. Call bind with its address')
      }
      let changed = this.sync(file, chainNonce)
      const nonce = BigInt(file.nonce)

      if (chainKey) {
        if (!same(word(chainKey), word(this.root(nonce)))) {
          throw new WalletError(
            'the key in force on chain is not one this wallet derives: the account was recovered to another key. Refusing to sign',
          )
        }
      }

      const m = hex(msg)
      let slot = file.signed.findIndex((s) => s.msg === m)
      let rho: Bytes
      const spent = slot < 0
      if (spent) {
        if (file.signed.length >= this.capacity && file.signed.every((s) => s.msg === UNKNOWN)) {
          throw new WalletError(
            `this wallet was restored from a backup, and any key of transaction ${nonce} may have signed before. It signs again from transaction ${nonce + 1n}: when a pending transaction lands, or when the recovery key moves the account on`,
          )
        }
        if (file.signed.length >= this.capacity) {
          throw new WalletError(
            `all ${this.capacity} one-time keys for transaction ${nonce} have signed different messages; send one of those, or use the recovery key`,
          )
        }
        slot = file.signed.length
        rho = this.core.rho(this.secretOf(nonce), this.pubSeed, this.height, nonce, slot, msg)
        file.signed.push({ msg: m, rho: hex(rho) })
        changed = true
      } else {
        // The stored randomizer, not a recomputed one: the same key with another randomizer would be a
        // second, different one-time signature.
        rho = unhex(file.signed[slot]!.rho, this.core.rhoLen, 'randomizer')
      }
      // Nothing is signed unless this resolves. If it rejects, the key is not spent and not recorded.
      if (changed) await this.store.save(file)
      const signature = this.core.sign(this.secretOf(nonce), this.pubSeed, this.height, nonce, slot, msg, rho)
      return { signature, slot, spent }
    })
  }

  /**
   * Accept that the account is at `chainNonce` although this wallet did not sign for everything before
   * it: after a recovery, or when another copy of the wallet was used.
   */
  async adopt(chainNonce: bigint): Promise<void> {
    await this.store.exclusive(async () => {
      const file = await this.read()
      if (chainNonce < BigInt(file.nonce)) throw new WalletError('the wallet is already past that transaction')
      if (chainNonce === BigInt(file.nonce)) return
      file.nonce = chainNonce.toString()
      file.signed = []
      await this.store.save(file)
    })
  }

  /**
   * Sign `msg` with the recovery key. That key has no state that matters for safety: the same message
   * always gives the same signature. The count is kept because the key weakens gradually once it has
   * signed more than `core.recoveryBudget` different messages.
   */
  async signRecovery(msg: Bytes): Promise<{ signature: Bytes; count: number }> {
    if (msg.length !== 32) throw new WalletError('a message is 32 bytes')
    return this.store.exclusive(async () => {
      const file = await this.read()
      const m = hex(msg)
      if (!file.recoverySigned.includes(m)) {
        if (file.recoverySigned.length >= this.core.recoveryBudget) {
          throw new WalletError(
            `the recovery key has signed ${file.recoverySigned.length} different messages, all it signs at full strength`,
          )
        }
        file.recoverySigned.push(m)
        await this.store.save(file)
      }
      return {
        signature: this.core.recoverySign(this.recoverySecret, this.pubSeed, msg),
        count: file.recoverySigned.length,
      }
    })
  }

  /** The stored state, seeds included. Whoever holds it holds the account. */
  async backup(): Promise<WalletFile> {
    return this.read()
  }

  /** Bring `file` in line with the chain: a landed transaction kills its tree. Returns whether it changed. */
  private sync(file: WalletFile, chainNonce: bigint): boolean {
    const nonce = BigInt(file.nonce)
    if (chainNonce < nonce) {
      throw new WalletError(
        `the chain is at transaction ${chainNonce} but this wallet already signed for ${nonce}: wrong chain or wrong wallet`,
      )
    }
    if (chainNonce === nonce) return false
    // The chain moves by one when a message this wallet signed lands. If it moved although this wallet
    // signed nothing for the current number, or by more than one, somebody else signed.
    if (file.signed.length === 0 || chainNonce > nonce + 1n) {
      throw new WalletError(
        `the account is at transaction ${chainNonce}, but this wallet last signed for ${nonce} and did not sign everything in between. Something else signed for this account: a recovery, or a copy of this wallet`,
      )
    }
    file.nonce = chainNonce.toString()
    file.signed = []
    return true
  }

  private async read(): Promise<WalletFile> {
    const file = this.pending ?? (await this.store.load())
    if (!file) throw new WalletError('the wallet is gone from storage')
    if (
      file.pubSeed !== hex(this.pubSeed) ||
      `${file.hotSeed}|${file.recoverySeed}` !== this.seeds ||
      file.height !== this.height ||
      file.chainId !== this.chainId ||
      (file.account !== undefined && !isAccount(file.account)) ||
      (this.boundTo !== undefined && file.account !== this.boundTo) ||
      !/^\d+$/.test(file.nonce) ||
      !Array.isArray(file.signed) ||
      !Array.isArray(file.recoverySigned)
    ) {
      throw new WalletError('the wallet in storage is not the one that was opened')
    }
    // Another tab may have recorded the account since this one opened the wallet.
    this.take(file.account)
    return file
  }
}

/** A store that lives in memory: for tests, and for trying the wallet without keeping anything. */
export class MemoryStore implements Store {
  private json: string | undefined
  private tail: Promise<unknown> = Promise.resolve()
  /** Set to make the next `save` fail, as storage does when it is full or taken away. */
  failNextSave = false
  saves = 0

  exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.tail.then(fn, fn)
    this.tail = run.catch(() => undefined)
    return run
  }
  async load(): Promise<WalletFile | undefined> {
    return this.json === undefined ? undefined : (JSON.parse(this.json) as WalletFile)
  }
  async save(file: WalletFile): Promise<void> {
    if (this.failNextSave) {
      this.failNextSave = false
      throw new Error('storage refused the write')
    }
    this.saves++
    this.json = JSON.stringify(file)
  }
}

/**
 * The store of a browser: IndexedDB for the state, the Web Locks API between tabs.
 *
 * A write is made in a transaction with `durability: "strict"` and `save` resolves on its `complete`
 * event: the browser has then been asked to flush it to disk, which the default mode does not promise.
 * Without the Web Locks API there is no way to keep two tabs apart, and the store refuses to work.
 */
export class IndexedDbStore implements Store {
  constructor(
    /** Name of the wallet: one record, one lock. */
    readonly name = 'default',
    private readonly database = 'rolling-xmss',
  ) {}

  exclusive<T>(fn: () => Promise<T>): Promise<T> {
    if (typeof navigator === 'undefined' || !navigator.locks) {
      throw new WalletError('this browser has no Web Locks API: two tabs could not be kept from using one key')
    }
    return navigator.locks.request(`${this.database}:${this.name}`, { mode: 'exclusive' }, fn) as Promise<T>
  }

  private open(): Promise<IDBDatabase> {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(this.database, 1)
      req.onupgradeneeded = () => req.result.createObjectStore('wallets')
      req.onsuccess = () => resolve(req.result)
      req.onerror = () => reject(req.error ?? new Error('IndexedDB did not open'))
      req.onblocked = () => reject(new Error('IndexedDB is blocked by another tab'))
    })
  }

  async load(): Promise<WalletFile | undefined> {
    const db = await this.open()
    try {
      return await new Promise((resolve, reject) => {
        const req = db.transaction('wallets', 'readonly').objectStore('wallets').get(this.name)
        req.onsuccess = () => resolve(req.result as WalletFile | undefined)
        req.onerror = () => reject(req.error ?? new Error('IndexedDB read failed'))
      })
    } finally {
      db.close()
    }
  }

  async save(file: WalletFile): Promise<void> {
    const db = await this.open()
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction('wallets', 'readwrite', { durability: 'strict' })
        tx.objectStore('wallets').put(file, this.name)
        tx.oncomplete = () => resolve()
        tx.onerror = () => reject(tx.error ?? new Error('IndexedDB write failed'))
        tx.onabort = () => reject(tx.error ?? new Error('IndexedDB write was aborted'))
      })
    } finally {
      db.close()
    }
  }

  /** Delete the wallet. There is no way back without a backup. */
  async erase(): Promise<void> {
    await this.exclusive(async () => {
      const db = await this.open()
      try {
        await new Promise<void>((resolve, reject) => {
          const tx = db.transaction('wallets', 'readwrite', { durability: 'strict' })
          tx.objectStore('wallets').delete(this.name)
          tx.oncomplete = () => resolve()
          tx.onerror = () => reject(tx.error ?? new Error('IndexedDB delete failed'))
        })
      } finally {
        db.close()
      }
    })
  }
}
