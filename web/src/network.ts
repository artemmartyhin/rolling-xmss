/** Where the account lives on Sepolia, and how to reach a bundler there without an API key. */
import { type Address, type Hex, createPublicClient, http } from 'viem'
import { createBundlerClient } from 'viem/account-abstraction'
import { sepolia } from 'viem/chains'

export const SEPOLIA = {
  chain: sepolia,
  /** RollingAccountFactory, parameter set l1, deployed 2026-12-28. See docs/TESTNET.md. */
  factory: '0xa7963771151149b59b2712caa0ee4fe2719305b4' as Address,
  /** Parameter set the factory's accounts verify. A signer built for another one is of no use to them. */
  profile: 'l1/N16/S16/R24/C32/T314/L20',
  rpc: 'https://ethereum-sepolia-rpc.publicnode.com',
  /** Public bundler endpoints that serve EntryPoint v0.7 on Sepolia. Rate-limited, good for a demonstration. */
  bundlers: {
    pimlico: 'https://public.pimlico.io/v2/11155111/rpc',
    candide: 'https://api.candide.dev/public/v3/sepolia',
  },
  explorer: 'https://sepolia.etherscan.io',
} as const

export type BundlerName = keyof typeof SEPOLIA.bundlers

export function sepoliaClients(bundler: BundlerName = 'pimlico', rpc: string = SEPOLIA.rpc) {
  const client = createPublicClient({ chain: sepolia, transport: http(rpc) })
  const bundlerClient = createBundlerClient({
    client,
    transport: http(SEPOLIA.bundlers[bundler]),
    userOperation: {
      // A bundler refuses an operation that offers less than its own floor. Pimlico's bundler states
      // that floor; elsewhere the chain's estimate is raised by half, since every change of fee after
      // signing would cost the account a one-time key.
      async estimateFeesPerGas({ bundlerClient }) {
        if (bundler === 'pimlico') {
          const price = (await bundlerClient.request({
            method: 'pimlico_getUserOperationGasPrice' as never,
            params: [] as never,
          })) as { fast: { maxFeePerGas: Hex; maxPriorityFeePerGas: Hex } }
          return {
            maxFeePerGas: BigInt(price.fast.maxFeePerGas),
            maxPriorityFeePerGas: BigInt(price.fast.maxPriorityFeePerGas),
          }
        }
        const fees = await client.estimateFeesPerGas()
        return {
          maxFeePerGas: (fees.maxFeePerGas * 3n) / 2n,
          maxPriorityFeePerGas: (fees.maxPriorityFeePerGas * 3n) / 2n,
        }
      },
    },
  })
  return { client, bundlerClient }
}
