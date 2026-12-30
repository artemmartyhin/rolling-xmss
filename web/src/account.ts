/**
 * RollingAccount4337 as a viem smart account: the account of this repository behind the interface
 * that `viem/account-abstraction` gives every ERC-4337 account, so that a bundler client can prepare,
 * sign and send its user operations.
 *
 * Three things differ from an account with an ECDSA owner.
 *
 *   - A signature spends a one-time key. `signUserOperation` is the only place that signs, and viem
 *     calls it once per operation, after gas and fees are filled in. Changing any of those afterwards
 *     makes a different message and takes the next key of the same tree; a tree has 2^height of them.
 *   - The signature field is `nextRoot (32 bytes) | signature`: every operation installs the key of
 *     the next one.
 *   - There is no `signMessage` and no `signTypedData`. The account has no ERC-1271 on purpose: a
 *     signature over an off-chain message would spend a key that no transaction ever retires.
 *
 * And the keys belong to one chain and one account. A wallet made for a chain refuses a client of
 * another one, and it is told the account's address as soon as the factory has computed it: every key
 * after the first is made for that address (`Wallet.bind`).
 *
 * The bundler cannot estimate the gas of validation. It simulates with a placeholder signature, and
 * the verifier turns a wrong signature away at its first check, long before the work a real one costs.
 * So the account states its own verification gas; the bundler estimates the rest.
 */
import {
  type Address,
  type Hex,
  bytesToHex,
  concatHex,
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionData,
  hexToBytes,
  keccak256,
  parseAbi,
  stringToHex,
} from 'viem'
import {
  type SmartAccountImplementation,
  entryPoint07Abi,
  entryPoint07Address,
  getUserOperationHash,
  toSmartAccount,
} from 'viem/account-abstraction'
import { getCode, readContract } from 'viem/actions'
import type { Bytes } from './core'
import type { Wallet } from './wallet'

export const rollingAccountAbi = parseAbi([
  'struct Call { address to; uint256 value; bytes data; }',
  'function executeFromEntryPoint(address to, uint256 value, bytes data)',
  'function executeBatchFromEntryPoint(Call[] calls)',
  'function keyState() view returns (bytes32 root, uint64 nonce)',
  'function userOpDigest(bytes32 userOpHash, bytes32 nextRoot) pure returns (bytes32)',
  'function entryPoint() view returns (address)',
  'function pubSeed() view returns (bytes32)',
  'function height() view returns (uint256)',
  'function recoveryKey() view returns (bytes32)',
  'function signaturesPerKey() view returns (uint256)',
  'function recover(bytes32 newRoot, bytes sig)',
  'function recoverDigest(bytes32 newRoot) view returns (bytes32)',
  'error BadSignature()',
  'error OnlyEntryPoint()',
  'error ExecutionFailed(bytes ret)',
  'error BatchCallFailed(uint256 index)',
])

export const rollingAccountFactoryAbi = parseAbi([
  'function createAccount(bytes32 pubSeed, bytes32 root, uint8 height, bytes32 recoveryKey, address entryPoint) returns (address account)',
  'function getAddress(bytes32 pubSeed, bytes32 root, uint8 height, bytes32 recoveryKey, address entryPoint) view returns (address)',
  'function implementation() view returns (address)',
])

/** Domain tag of a user operation signature, as in RollingAccount4337.sol. */
const USEROP_TAG = keccak256(stringToHex('RollingAccount4337.userOp'))
/** Domain tag of a recovery signature, as in RollingAccount.sol. */
const RECOVER_TAG = keccak256(stringToHex('RollingAccount.recover'))

function leftAligned(b: Bytes): Hex {
  const w = new Uint8Array(32)
  w.set(b)
  return bytesToHex(w)
}

/** The 32-byte message the hot key signs for a user operation: `userOpDigest` of the account. */
export function userOpDigest(userOpHash: Hex, nextRoot: Hex): Hex {
  return keccak256(
    encodeAbiParameters([{ type: 'bytes32' }, { type: 'bytes32' }, { type: 'bytes32' }], [USEROP_TAG, userOpHash, nextRoot]),
  )
}

/** The 32-byte message the recovery key signs to move `account` from transaction `nonce` to `newRoot`. */
export function recoverDigest(chainId: number, account: Address, nonce: bigint, newRoot: Hex): Hex {
  return keccak256(
    encodeAbiParameters(
      [{ type: 'bytes32' }, { type: 'uint256' }, { type: 'address' }, { type: 'uint256' }, { type: 'bytes32' }],
      [RECOVER_TAG, BigInt(chainId), account, nonce, newRoot],
    ),
  )
}

/** A recovery, ready to be sent by anybody: the signature is the authorisation, the sender is nobody. */
export type Recovery = {
  /** Transaction number the account is moved past. */
  transactionNumber: bigint
  /** The key the account will hold afterwards: the wallet's own key for the next transaction. */
  newRoot: Hex
  /** Plain transactions to send in this order. The first creates the account if it is not on chain. */
  calls: { to: Address; data: Hex; what: string }[]
  /** Different messages the recovery key has signed, this one included, and how many it signs at full strength. */
  signed: number
  budget: number
}

export type KeyState = {
  /** Whether the account's code is on chain. */
  deployed: boolean
  /** Transactions the account has accepted: the number of the tree that signs next. */
  nonce: bigint
  /** The key in force, left-aligned in a word. */
  root: Hex
}

export type RollingAccountImplementation = SmartAccountImplementation<
  typeof entryPoint07Abi,
  '0.7',
  {
    abi: typeof rollingAccountAbi
    factory: { abi: typeof rollingAccountFactoryAbi; address: Address }
    wallet: Wallet
    /** The account's key and transaction number, from the chain. */
    getKeyState: () => Promise<KeyState>
    /**
     * Sign, with the recovery key, a move of the account to the wallet's key for the next transaction.
     * Nothing is sent: the result is calldata for a plain transaction from any address.
     */
    signRecovery: () => Promise<Recovery>
  }
>
export type RollingAccount = Awaited<ReturnType<typeof toRollingAccount>>

export type ToRollingAccountParameters = {
  client: RollingAccountImplementation['client']
  /** The keys, and the record of which of them have signed. */
  wallet: Wallet
  /** RollingAccountFactory on the client's chain. */
  factoryAddress: Address
  /**
   * Gas given to validation. The verifier itself needs about 70,000; a first operation also creates
   * the account through the factory. Gas that is not used is not charged, but the account must hold
   * enough to cover the limit.
   */
  verificationGas?: { deployed: bigint; undeployed: bigint }
}

export const DEFAULT_VERIFICATION_GAS = { deployed: 250_000n, undeployed: 1_500_000n } as const

export async function toRollingAccount(parameters: ToRollingAccountParameters) {
  const { client, wallet, factoryAddress } = parameters
  const verificationGas = parameters.verificationGas ?? DEFAULT_VERIFICATION_GAS
  const entryPoint = { abi: entryPoint07Abi, address: entryPoint07Address, version: '0.7' } as const
  const factory = { abi: rollingAccountFactoryAbi, address: factoryAddress } as const
  if (wallet.chainId !== undefined && client.chain?.id !== wallet.chainId) {
    throw new Error(
      `the keys of this wallet are made for chain ${wallet.chainId}, and the client is on ${client.chain?.id ?? 'no chain it names'}: nothing is signed there`,
    )
  }

  const setup = [
    leftAligned(wallet.pubSeed),
    leftAligned(wallet.root(0n)),
    wallet.height,
    leftAligned(wallet.recoveryKey()),
    entryPoint.address,
  ] as const

  let address: Address | undefined
  const getAddress = async () => {
    if (address === undefined) {
      const computed = await readContract(client, { ...factory, functionName: 'getAddress', args: setup })
      // From here on the wallet signs for this account and no other. A wallet that already signs for
      // another one, made through another factory for instance, refuses.
      await wallet.bind(computed)
      address = computed
    }
    return address
  }

  async function getKeyState(): Promise<KeyState> {
    const account = await getAddress()
    const code = await getCode(client, { address: account })
    if (!code || code === '0x') return { deployed: false, nonce: 0n, root: leftAligned(wallet.root(0n)) }
    const [root, nonce] = await readContract(client, { abi: rollingAccountAbi, address: account, functionName: 'keyState' })
    return { deployed: true, nonce, root }
  }

  async function signRecovery(): Promise<Recovery> {
    const chainId = client.chain?.id
    if (chainId === undefined) throw new Error('the client has no chain: a recovery is signed for one chain')
    const account = await getAddress()
    const state = await getKeyState()
    const newRoot = leftAligned(wallet.root(state.nonce + 1n))
    const digest = recoverDigest(chainId, account, state.nonce, newRoot)
    if (state.deployed) {
      // The account's own reading of the same message. A difference would mean a signature that the
      // account refuses, for which the recovery key would have been used for nothing.
      const onChain = await readContract(client, { abi: rollingAccountAbi, address: account, functionName: 'recoverDigest', args: [newRoot] })
      if (onChain !== digest) throw new Error('the account computes another recovery message than this wallet: nothing was signed')
    }
    const { signature, count } = await wallet.signRecovery(hexToBytes(digest))
    const recover = {
      to: account,
      data: encodeFunctionData({ abi: rollingAccountAbi, functionName: 'recover', args: [newRoot, bytesToHex(signature)] }),
      what: 'recover: the account takes the key of the next transaction',
    }
    const create = {
      to: factory.address,
      data: encodeFunctionData({ ...factory, functionName: 'createAccount', args: setup }),
      what: 'createAccount: puts the account on chain',
    }
    return {
      transactionNumber: state.nonce,
      newRoot,
      calls: state.deployed ? [recover] : [create, recover],
      signed: count,
      budget: wallet.core.recoveryBudget,
    }
  }

  return toSmartAccount({
    client,
    entryPoint,
    extend: { abi: rollingAccountAbi, factory, wallet, getKeyState, signRecovery },

    getAddress,

    /**
     * The EntryPoint's nonce for this account under key 0: 0, 1, 2, ...
     *
     * viem's default takes a new key from the clock for every operation, so that operations can be
     * sent in parallel. Each new key is a new storage slot in the EntryPoint, paid for by the account,
     * and this account has no use for parallel operations: its one-time keys come strictly in order.
     */
    async getNonce() {
      return readContract(client, {
        abi: entryPoint.abi,
        address: entryPoint.address,
        functionName: 'getNonce',
        args: [await getAddress(), 0n],
      })
    },

    async getFactoryArgs() {
      return { factory: factory.address, factoryData: encodeFunctionData({ ...factory, functionName: 'createAccount', args: setup }) }
    },

    async encodeCalls(calls) {
      if (calls.length === 1) {
        const call = calls[0]!
        return encodeFunctionData({
          abi: rollingAccountAbi,
          functionName: 'executeFromEntryPoint',
          args: [call.to, call.value ?? 0n, call.data ?? '0x'],
        })
      }
      return encodeFunctionData({
        abi: rollingAccountAbi,
        functionName: 'executeBatchFromEntryPoint',
        args: [calls.map((call) => ({ to: call.to, value: call.value ?? 0n, data: call.data ?? '0x' }))],
      })
    },

    async decodeCalls(data) {
      const decoded = decodeFunctionData({ abi: rollingAccountAbi, data })
      if (decoded.functionName === 'executeFromEntryPoint') {
        return [{ to: decoded.args[0], value: decoded.args[1], data: decoded.args[2] }]
      }
      if (decoded.functionName === 'executeBatchFromEntryPoint') {
        return decoded.args[0].map((call) => ({ to: call.to, value: call.value, data: call.data }))
      }
      throw new Error(`not a call of this account: ${decoded.functionName}`)
    },

    /**
     * A placeholder of the right length. Its bytes are non-zero so that the bundler prices the
     * calldata of a real signature, which has almost no zero bytes.
     */
    async getStubSignature() {
      return bytesToHex(new Uint8Array(32 + wallet.core.signatureLength(wallet.height)).fill(0xff))
    },

    async signUserOperation(parameters) {
      const { chainId = client.chain?.id, ...userOperation } = parameters
      if (chainId === undefined) throw new Error('the client has no chain: the user operation hash needs a chain id')
      const sender = await getAddress()
      const userOpHash = getUserOperationHash({
        chainId,
        entryPointAddress: entryPoint.address,
        entryPointVersion: entryPoint.version,
        userOperation: { ...userOperation, sender, signature: '0x' },
      })
      const state = await getKeyState()
      const nextRoot = leftAligned(wallet.root(state.nonce + 1n))
      const digest = userOpDigest(userOpHash, nextRoot)
      const { signature } = await wallet.sign(state.nonce, hexToBytes(digest), hexToBytes(state.root))
      return concatHex([nextRoot, bytesToHex(signature)])
    },

    async signMessage() {
      throw new Error(
        'this account signs transactions only: a signature over a message would spend a one-time key that no transaction retires',
      )
    },
    async signTypedData() {
      throw new Error(
        'this account signs transactions only: a signature over typed data would spend a one-time key that no transaction retires',
      )
    },

    userOperation: {
      async estimateGas(userOperation) {
        if (userOperation.verificationGasLimit !== undefined) return undefined
        const { deployed } = await getKeyState()
        return { verificationGasLimit: deployed ? verificationGas.deployed : verificationGas.undeployed }
      },
    },
  })
}
