import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { spake2 } from '../../../../src/index.js'
import { fromHex, toHex } from '../../../../src/lib/bytes.js'

describe('SPAKE2 RFC 9382 edge cases', function () {
  const mhf = { n: 16, r: 1, p: 1 }

  it('encodes absent identities as two explicit zero-length fields', async function () {
    const protocol = spake2({ mhf })
    const password = 'password'
    const salt = 'salt'
    const verifier = await protocol.computeVerifier(password, salt)
    const a = await protocol.startClient(undefined, undefined, password, salt)
    const b = await protocol.startServer(undefined, undefined, verifier)
    const messageA = a.getMessage()
    const messageB = b.getMessage()
    const secretA = a.finish(messageB)
    const secretB = b.finish(messageA)

    assert.strictEqual(toHex(secretA.transcript.subarray(0, 16)), '00000000000000000000000000000000')
    assert.deepStrictEqual(secretA.toUint8Array(), secretB.toUint8Array())
    assert.doesNotThrow(() => secretA.verify(secretB.getConfirmation()))
    assert.doesNotThrow(() => secretB.verify(secretA.getConfirmation()))
    assert.throws(() => a.finish(messageB), /only be called once/)
  })

  it('supports binary AAD without string coercion', async function () {
    const protocol = spake2({ mhf, kdf: { AAD: Uint8Array.from([0x00, 0xff, 0x01]) } })
    const verifier = await protocol.computeVerifier('password', 'salt')
    const a = await protocol.startClient('A', 'B', 'password', 'salt')
    const b = await protocol.startServer('A', 'B', verifier)
    const messageA = a.getMessage()
    const messageB = b.getMessage()
    const secretA = a.finish(messageB)
    const secretB = b.finish(messageA)
    assert.doesNotThrow(() => secretA.verify(secretB.getConfirmation()))
  })

  it('rejects non-canonical point encodings and malformed verifiers', async function () {
    const suite = 'P256-SHA256-HKDF-SHA256-HMAC-SHA256'
    const protocol = spake2({ suite, mhf })
    const verifier = await protocol.computeVerifier('password', 'salt')
    await assert.rejects(
      protocol.startServer('A', 'B', verifier.subarray(1)),
      /exactly 32 bytes/
    )

    const a = await protocol.startClient('A', 'B', 'password', 'salt')
    const b = await protocol.startServer('A', 'B', verifier)
    a.getMessage()
    const messageB = b.getMessage()
    const compressedB = Uint8Array.from([
      0x02 | (messageB[messageB.length - 1] & 1),
      ...messageB.subarray(1, 33)
    ])
    assert.throws(() => a.finish(compressedB), /non-canonical/)
  })

  it('rejects Ed25519 points outside the prime-order subgroup', async function () {
    const protocol = spake2({ mhf })
    const a = await protocol.startClient('A', 'B', 'password', 'salt')
    a.getMessage()
    // (0, -1) is the canonical Ed25519 point of order two.
    const orderTwo = fromHex('ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f')
    assert.throws(() => a.finish(orderTwo), /prime-order subgroup/)
  })
})
