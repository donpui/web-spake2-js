import assert from 'node:assert/strict'
import { createHash, createHmac, randomBytes } from 'node:crypto'
import { describe, it } from 'node:test'
import { hmacSha256, hmacSha512 } from '../../../src/lib/hmac.js'
import { sha256, sha512 } from '../../../src/lib/hash.js'

describe('hash and HMAC wrappers', function () {
  it('matches node:crypto', function () {
    for (const length of [0, 1, 55, 56, 64, 111, 112, 128, 1000]) {
      const data = randomBytes(length)
      const key = randomBytes(length)
      for (const [name, hash, mac] of [['sha256', sha256, hmacSha256], ['sha512', sha512, hmacSha512]]) {
        assert.deepStrictEqual(Buffer.from(hash(data)), createHash(name).update(data).digest())
        assert.deepStrictEqual(Buffer.from(mac(data, key)), createHmac(name, key).update(data).digest())
      }
    }
  })
})
