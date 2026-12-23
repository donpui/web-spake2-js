import assert from 'node:assert/strict'
import { hkdfSync } from 'node:crypto'
import { describe, it } from 'node:test'

import { fromHex, toHex } from '../../../src/lib/bytes.js'
import { hkdfSha256, hkdfSha512 } from '../../../src/lib/kdf.js'

describe('lib/kdf.js', function () {
  it('matches RFC 5869 test case 1', function () {
    const okm = hkdfSha256(fromHex('000102030405060708090a0b0c'), fromHex('0b'.repeat(22)), fromHex('f0f1f2f3f4f5f6f7f8f9'), 42)
    assert.equal(toHex(okm), '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865')
  })

  it('matches Node for empty salts and several lengths', function () {
    for (const [hkdf, hash] of [[hkdfSha256, 'sha256'], [hkdfSha512, 'sha512']]) {
      for (const length of [16, 64, 200]) {
        assert.equal(toHex(hkdf('', 'key', 'info', length)), toHex(hkdfSync(hash, 'key', '', 'info', length)))
      }
    }
  })
})
