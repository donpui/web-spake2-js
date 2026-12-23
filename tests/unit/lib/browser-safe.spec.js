import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { builtinModules } from 'node:module'
import { describe, it } from 'node:test'

const src = new URL('../../../src/', import.meta.url)

describe('browser support', function () {
  // Bundlers may polyfill Node modules silently, so check the source itself.
  it('src does not import Node modules', function () {
    const files = readdirSync(src, { recursive: true }).filter(file => file.endsWith('.js'))
    assert.ok(files.length > 5)
    for (const file of files) {
      const code = readFileSync(new URL(file, src), 'utf8')
      for (const [, name] of code.matchAll(/(?:from|import|import\(|require\()\s*['"]([^'"]+)['"]/g)) {
        assert.ok(!name.startsWith('node:') && !builtinModules.includes(name), `${file} imports ${name}`)
      }
    }
  })
})
