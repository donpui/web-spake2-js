import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import BN from 'bn.js'

import { CURVES, Elliptic } from '../../../src/lib/elliptic.js'

describe('lib/elliptic.js', function () {
  describe('Elliptic', function () {
    it('round-trips canonical Ed25519 points', async function () {
      const ec = new Elliptic(CURVES.ed25519)
      assert(ec.ec.validate(ec.M))
      assert(ec.ec.validate(ec.N))
      assert.deepStrictEqual(ec.encodePoint(ec.decodePoint(ec.encodePoint(ec.M))), ec.encodePoint(ec.M))
    })

    it('rejects a non-canonical Ed25519 y-coordinate', function () {
      const ec = new Elliptic(CURVES.ed25519)
      const fieldPrime = new BN(2).pow(new BN(255)).subn(19)
      const nonCanonical = fieldPrime.toArrayLike(Uint8Array, 'le', 32)
      assert.throws(() => ec.decodePoint(nonCanonical), /non-canonical/)
    })
  })
})
