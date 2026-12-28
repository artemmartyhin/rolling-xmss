import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { loadCore } from '../src/core'

export const WASM = 'core/target/wasm32-unknown-unknown/release/rolling_xmss_core.wasm'
const SIGNER = ['../signer/target/release/signer.exe', '../signer/target/release/signer'].find(existsSync)

export const core = () => loadCore(readFileSync(WASM))

/** Run the command line signer of the repository and return what it printed. */
export function signer(...args: (string | number | bigint)[]): string {
  if (!SIGNER) throw new Error('build the signer first: cargo build --release in signer/')
  return execFileSync(SIGNER, args.map(String), { encoding: 'utf8' }).trim()
}

export const hex = (b: Uint8Array) => '0x' + Buffer.from(b).toString('hex')
export const bytes = (h: string) => new Uint8Array(Buffer.from(h.replace(/^0x/, ''), 'hex'))
/** Test bytes that are plainly not a secret: `len` copies of `fill`. */
export const filled = (len: number, fill: number) => new Uint8Array(len).fill(fill)
