import assert from 'node:assert/strict'
import { createHash, createHmac, randomBytes } from 'node:crypto'
import { describe, it } from 'node:test'
import { hmac } from '@noble/hashes/hmac.js'
import { sha256, sha512 } from '@noble/hashes/sha2.js'

// The library prefers node:crypto, so the code browsers run is checked here.
describe('JavaScript hash fallback', function () {
  it('matches node:crypto', function () {
    for (const length of [0, 1, 55, 56, 64, 111, 112, 128, 1000]) {
      const data = randomBytes(length)
      const key = randomBytes(length)
      for (const [name, hash] of [['sha256', sha256], ['sha512', sha512]]) {
        assert.deepStrictEqual(Buffer.from(hash(data)), createHash(name).update(data).digest())
        assert.deepStrictEqual(Buffer.from(hmac(hash, key, data)), createHmac(name, key).update(data).digest())
      }
    }
  })
})
