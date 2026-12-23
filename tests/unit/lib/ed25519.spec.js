import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { describe, it } from 'node:test'
import BN from 'bn.js'

import { BASE, ORDER, bytesToBigInt, decodePoint, encodePoint } from '../../../src/lib/ed25519.js'
import { CURVES, Elliptic } from '../../../src/lib/elliptic.js'
import { fromHex, toHex } from '../../../src/lib/bytes.js'

const reference = new Elliptic(CURVES.ed25519)
const toBN = scalar => new BN(scalar.toString(16), 16)
const outcome = decode => {
  try {
    return toHex(decode())
  } catch {
    return 'rejected'
  }
}

describe('internal Ed25519', function () {
  it('agrees with elliptic on multiplication, addition and negation', function () {
    const scalars = [0n, 1n, 2n, ORDER - 1n]
    for (let i = 0; i < 16; i++) scalars.push(bytesToBigInt(randomBytes(40)) % ORDER)

    const other = decodePoint(fromHex(CURVES.ed25519.M))
    for (const k of scalars) {
      assert.strictEqual(
        toHex(encodePoint(BASE.mul(k).add(other.mul(k).neg()))),
        toHex(reference.encodePoint(reference.P.mul(toBN(k)).add(reference.M.mul(toBN(k)).neg())))
      )
    }
  })

  it('accepts and rejects the same encodings as elliptic', function () {
    const encodings = [
      '01' + '00'.repeat(31), // identity
      '01' + '00'.repeat(30) + '80', // identity with the sign bit set
      '00'.repeat(32), // order 4
      'ec' + 'ff'.repeat(30) + '7f', // order 2
      'ed' + 'ff'.repeat(30) + '7f', // y = p
      'ee' + 'ff'.repeat(30) + '7f', // y = p + 1
      'ff'.repeat(32),
      '00'.repeat(31),
      '00'.repeat(33)
    ]
    for (let i = 0; i < 40; i++) encodings.push(randomBytes(32).toString('hex'))

    for (const hex of encodings) {
      assert.strictEqual(
        outcome(() => encodePoint(decodePoint(fromHex(hex)))),
        outcome(() => reference.encodePoint(reference.decodePoint(hex))),
        hex
      )
    }
  })

  it('has a generator of the expected order and bounds scalars', function () {
    assert.ok(!BASE.isIdentity())
    assert.ok(BASE.mul(ORDER).isIdentity())
    assert.throws(() => BASE.mul(-1n), /out of range/)
    assert.throws(() => BASE.mul(ORDER + 1n), /out of range/)
  })
})
