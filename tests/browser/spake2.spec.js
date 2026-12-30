import { createHash, createHmac } from 'node:crypto'
import { test, expect } from '@playwright/test'
import { execFileSync } from 'child_process'
import path from 'path'
import { fileURLToPath } from 'url'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)

const bundlePath = path.join(__dirname, 'dist', 'bundle.js')

test.beforeAll(() => {
  const entry = path.join(__dirname, 'spake2-demo.js')
  execFileSync('bun', ['build', entry, '--target=browser', `--outfile=${bundlePath}`])
})

test('SPAKE2+ and Magic Wormhole SPAKE2 run in browser', async ({ page }) => {
  await page.setContent('<html><body></body></html>')
  await page.addScriptTag({ path: bundlePath, type: 'module' })
  await page.evaluate(() => window.runSpake2Demo())
  const sharedHex = await page.evaluate(() => window.__spake2SharedKeyHex)
  expect(sharedHex).toHaveLength(64)
  const wormholeHex = await page.evaluate(() => window.__wormholeSharedKeyHex)
  expect(wormholeHex).toHaveLength(64)
})

test('browser hash and HMAC fallbacks match Node', async ({ page }) => {
  await page.addScriptTag({ path: bundlePath, type: 'module' })
  for (const length of [0, 55, 64, 112, 128, 1000]) {
    const data = 'a'.repeat(length)
    const key = 'b'.repeat(length)
    const actual = await page.evaluate(([data, key]) => window.hashDemo(data, key), [data, key])
    const algorithms = ['sha256', 'sha512']
    expect(actual).toEqual([
      ...algorithms.map(name => createHash(name).update(data).digest('hex')),
      ...algorithms.map(name => createHmac(name, key).update(data).digest('hex'))
    ])
  }
})
