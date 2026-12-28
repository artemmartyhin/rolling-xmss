/**
 * One transaction of the account, from the calls to the receipt, with every step reported.
 *
 * The order matters for a one-time key. Gas and fees are settled first, with a placeholder signature;
 * the real signature is made once, over the operation exactly as it will be sent; nothing about the
 * operation changes after that.
 */
import { type Address, type Hex, formatEther } from 'viem'
import type { BundlerClient } from 'viem/account-abstraction'
import type { RollingAccount } from './account'

export type Call = { to: Address; value?: bigint; data?: Hex }

export type Step =
  | { step: 'prepared'; preVerificationGas: bigint; verificationGasLimit: bigint; callGasLimit: bigint; maxFeePerGas: bigint; prefund: bigint; deploys: boolean }
  | { step: 'signed'; keyNumber: number; keysLeft: number; transactionNumber: bigint; signatureBytes: number; milliseconds: number }
  | { step: 'sent'; userOpHash: Hex }
  | { step: 'included'; success: boolean; transactionHash: Hex; gasUsed: bigint; cost: bigint }
  | { step: 'rolled'; transactionNumber: bigint; key: Hex }

export class NotEnoughFunds extends Error {
  override name = 'NotEnoughFunds'
  constructor(
    readonly has: bigint,
    readonly needs: bigint,
  ) {
    super(
      has === 0n
        ? 'the account holds nothing yet: send it a little Sepolia ETH first'
        : `the account holds ${formatEther(has)} ETH and this transaction needs up to ${formatEther(needs)}`,
    )
  }
}

export async function send(
  account: RollingAccount,
  bundlerClient: BundlerClient,
  calls: readonly Call[],
  report: (step: Step) => void,
  balance: () => Promise<bigint>,
): Promise<Hex> {
  const value = calls.reduce((sum, call) => sum + (call.value ?? 0n), 0n)
  // An account that holds nothing cannot even be estimated: the bundler's simulation stops where the
  // account should pay its prefund.
  const before = await balance()
  if (before === 0n || before < value) throw new NotEnoughFunds(before, value)

  const prepared = await bundlerClient.prepareUserOperation({ account, calls: [...calls] })
  const gas = prepared.preVerificationGas + prepared.verificationGasLimit + prepared.callGasLimit
  const prefund = gas * prepared.maxFeePerGas
  report({
    step: 'prepared',
    preVerificationGas: prepared.preVerificationGas,
    verificationGasLimit: prepared.verificationGasLimit,
    callGasLimit: prepared.callGasLimit,
    maxFeePerGas: prepared.maxFeePerGas,
    prefund,
    deploys: prepared.factory !== undefined,
  })
  const has = await balance()
  // Checked before signing: an operation the bundler turns away has still cost a one-time key.
  if (has < prefund + value) throw new NotEnoughFunds(has, prefund + value)

  const started = performance.now()
  const signature = await account.signUserOperation(prepared)
  const status = await account.wallet.status()
  report({
    step: 'signed',
    keyNumber: status.used,
    keysLeft: status.capacity - status.used,
    transactionNumber: status.nonce,
    signatureBytes: (signature.length - 2) / 2 - 32,
    milliseconds: Math.round(performance.now() - started),
  })

  // Sent as it stands. With `account` given, viem would prepare again and keep the placeholder.
  const userOpHash = await bundlerClient.sendUserOperation({
    ...prepared,
    signature,
    entryPointAddress: account.entryPoint.address,
  })
  report({ step: 'sent', userOpHash })

  const receipt = await bundlerClient.waitForUserOperationReceipt({ hash: userOpHash, timeout: 240_000 })
  report({
    step: 'included',
    success: receipt.success,
    transactionHash: receipt.receipt.transactionHash,
    gasUsed: receipt.actualGasUsed,
    cost: receipt.actualGasCost,
  })
  // The node that answers may be a block behind the one that produced the receipt.
  let state = await account.getKeyState()
  for (let i = 0; i < 20 && state.nonce <= status.nonce; i++) {
    await new Promise((resolve) => setTimeout(resolve, 1500))
    state = await account.getKeyState()
  }
  report({ step: 'rolled', transactionNumber: state.nonce, key: state.root })
  return receipt.receipt.transactionHash
}
