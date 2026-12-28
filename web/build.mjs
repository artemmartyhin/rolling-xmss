// Bundles the tests (for `node --test`), the scripts, the two-context lock test or the page (into dist/).
import { build } from 'esbuild'
import { cpSync, mkdirSync, readdirSync, rmSync, writeFileSync } from 'node:fs'

const WASM = 'core/target/wasm32-unknown-unknown/release/rolling_xmss_core.wasm'
const what = process.argv[2]

if (what === 'test') {
  rmSync('build/test', { recursive: true, force: true })
  await build({
    entryPoints: readdirSync('test').filter((f) => f.endsWith('.test.ts')).map((f) => `test/${f}`),
    outdir: 'build/test',
    outExtension: { '.js': '.mjs' },
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: 'node20',
    sourcemap: 'inline',
    logLevel: 'warning',
  })
} else if (what === 'scripts') {
  rmSync('build/scripts', { recursive: true, force: true })
  await build({
    entryPoints: ['scripts/sepolia.ts'],
    outdir: 'build/scripts',
    outExtension: { '.js': '.mjs' },
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: 'node20',
    logLevel: 'warning',
  })
} else if (what === 'locktest') {
  rmSync('build/locktest', { recursive: true, force: true })
  mkdirSync('build/locktest', { recursive: true })
  await build({
    entryPoints: ['test/browser-locks.ts'],
    outfile: 'build/locktest/main.js',
    bundle: true,
    platform: 'browser',
    format: 'esm',
    target: 'es2022',
    logLevel: 'warning',
  })
  writeFileSync(
    'build/locktest/index.html',
    '<!doctype html><meta charset="utf-8"><title>two contexts, one key store</title><pre id="out">running</pre><script type="module" src="main.js"></script>',
  )
  cpSync(WASM, 'build/locktest/rolling_xmss_core.wasm')
} else if (what === 'page') {
  rmSync('dist', { recursive: true, force: true })
  mkdirSync('dist', { recursive: true })
  await build({
    entryPoints: ['src/page/main.ts'],
    outfile: 'dist/main.js',
    bundle: true,
    platform: 'browser',
    format: 'esm',
    target: 'es2022',
    minify: true,
    sourcemap: true,
    logLevel: 'info',
  })
  cpSync('src/page/index.html', 'dist/index.html')
  cpSync('src/page/style.css', 'dist/style.css')
  cpSync(WASM, 'dist/rolling_xmss_core.wasm')
} else {
  console.error('usage: node build.mjs test|scripts|locktest|page')
  process.exit(2)
}
