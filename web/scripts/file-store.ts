// A wallet store in a file, for the scripts in this directory. One process at a time: there is no lock
// between processes here, unlike the command line signer of the repository. Use that for anything real.
import { closeSync, existsSync, fsyncSync, openSync, readFileSync, renameSync, writeSync } from 'node:fs'
import type { Store, WalletFile } from '../src/wallet'

export class FileStore implements Store {
  private tail: Promise<unknown> = Promise.resolve()
  constructor(readonly path: string) {}

  exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.tail.then(fn, fn)
    this.tail = run.catch(() => undefined)
    return run
  }
  async load(): Promise<WalletFile | undefined> {
    return existsSync(this.path) ? (JSON.parse(readFileSync(this.path, 'utf8')) as WalletFile) : undefined
  }
  async save(file: WalletFile): Promise<void> {
    const tmp = `${this.path}.tmp`
    const fd = openSync(tmp, 'w', 0o600)
    try {
      writeSync(fd, JSON.stringify(file, null, 2))
      fsyncSync(fd)
    } finally {
      closeSync(fd)
    }
    renameSync(tmp, this.path)
  }
}
