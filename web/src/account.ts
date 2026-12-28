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

  const setup = [
    leftAligned(wallet.pubSeed),
    leftAligned(wallet.root(0n)),
    wallet.height,
    leftAligned(wallet.recoveryKey()),
    entryPoint.address,
  ] as const

  let address: Address | undefined
  const getAddress = async () =>
    (address ??= await readContract(client, { ...factory, functionName: 'getAddress', args: setup }))

  async function getKeyState(): Promise<KeyState> {
    const account = await getAddress()
    const code = await getCode(client, { address: account })
    if (!code || code === '0x') return { deployed: false, nonce: 0n, root: leftAligned(wallet.root(0n)) }
    const [root, nonce] = await readContract(client, { abi: rollingAccountAbi, address: account, functionName: 'keyState' })
    return { deployed: true, nonce, root }
  }

  return toSmartAccount({
    client,
    entryPoint,
    extend: { abi: rollingAccountAbi, factory, wallet, getKeyState },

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
