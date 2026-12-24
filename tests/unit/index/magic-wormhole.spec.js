import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import BN from 'bn.js'

import { MagicWormholeSPAKE2, magicWormhole } from '../../../src/index.js'
import { toHex } from '../../../src/lib/bytes.js'

describe('Magic Wormhole SPAKE2 interoperability', function () {
  const code = '7-correct-horse-battery-staple'
  const appId = 'lothar.com/wormhole/text-or-file-xfer'

  // Generated independently with spake2==0.9, the Python package used by
  // magic-wormhole's SPAKE2_Symmetric implementation.
  const vector = {
    xA: 'b70c9bbef3e09049a6e109fa2776446f6db2cb3f1566db88c0ce540df7ae673',
    xB: '1ad568fa1fcee798311d154ddb00c889eaa70f433818f85ebf2191e0c1343d5',
    messageA: '539605af8772fab50402a46bc998615871442d3a24bb1296deb86260e1e6db4804',
    messageB: '53c986b71a6c2b1f006427ed854bb015e469776bb4d20d0b5d31ddc13a81663826',
    key: '9478af8724224d72271d72a6bd95ef18dedeffba4191efe9fe613ecac197e7e9'
  }

  it('matches the published Python implementation byte-for-byte', function () {
    const a = new MagicWormholeSPAKE2(code, appId, new BN(vector.xA, 16))
    const b = new MagicWormholeSPAKE2(code, appId, new BN(vector.xB, 16))

    const messageA = a.start()
    const messageB = b.start()
    assert.strictEqual(toHex(messageA), vector.messageA)
    assert.strictEqual(toHex(messageB), vector.messageB)
    assert.strictEqual(toHex(a.finish(messageB)), vector.key)
    assert.strictEqual(toHex(b.finish(messageA)), vector.key)
  })

  it('completes a live symmetric exchange', function () {
    const a = magicWormhole(code, appId)
    const b = magicWormhole(code, appId)
    const messageA = a.start()
    const messageB = b.start()
    assert.deepStrictEqual(a.finish(messageB), b.finish(messageA))
    assert.throws(() => a.finish(messageB), /only be called once/)
    assert.throws(() => a.start(), /only be called once/)
  })

  it('keeps secrets private and can abandon an exchange without changing caller buffers', function () {
    const input = Buffer.from(code)
    const a = magicWormhole(input, appId)
    a.start()
    assert.deepStrictEqual(Object.keys(a), [])
    a.destroy()
    a.destroy()
    assert.strictEqual(input.toString(), code)
    assert.throws(() => a.finish(new Uint8Array()), /only be called once/)
    const b = magicWormhole(code, appId)
    b.destroy()
    assert.throws(() => b.start(), /only be called once/)
  })

  it('requires non-empty code and appid inputs', function () {
    for (const empty of [null, undefined, '', new Uint8Array()]) {
      assert.throws(() => magicWormhole(empty, appId), /code is required/)
      assert.throws(() => magicWormhole(code, empty), /appid is required/)
    }
  })

  it('binds the key to the complete code and appid', function () {
    const a = new MagicWormholeSPAKE2(code, appId, new BN(vector.xA, 16))
    const wrongCode = new MagicWormholeSPAKE2('8-wrong-code', appId, new BN(vector.xB, 16))
    const messageA = a.start()
    const messageB = wrongCode.start()
    assert.notStrictEqual(toHex(a.finish(messageB)), toHex(wrongCode.finish(messageA)))
  })

  it('rejects reflection, wrong-side, and repeated use', function () {
    const reflected = new MagicWormholeSPAKE2(code, appId, new BN(vector.xA, 16))
    const message = reflected.start()
    assert.throws(() => reflected.start(), /only be called once/)
    assert.throws(() => reflected.finish(message), /reflected/)
    assert.throws(() => reflected.finish(message), /only be called once/)

    const wrongSide = new MagicWormholeSPAKE2(code, appId, new BN(vector.xB, 16))
    wrongSide.start()
    assert.throws(() => wrongSide.finish(Uint8Array.from([0x41, ...message.subarray(1)])), /invalid Magic Wormhole/)
  })

  it('accepts the ephemeral scalar in every supported form', function () {
    const hex = vector.xA.padStart(64, '0')
    const bytes = Uint8Array.from(hex.match(/../g), byte => parseInt(byte, 16))
    for (const scalar of [BigInt('0x' + hex), new BN(hex, 16), hex, bytes]) {
      assert.strictEqual(toHex(new MagicWormholeSPAKE2(code, appId, scalar).start()), vector.messageA)
    }
    for (const scalar of [-1n, new BN(-1), '-1', 'ff'.repeat(32), 'not hex']) {
      assert.throws(() => new MagicWormholeSPAKE2(code, appId, scalar), /ephemeral scalar/)
    }
  })

  it('rejects peer points outside the prime-order subgroup', function () {
    const points = [
      '01' + '00'.repeat(31), // identity
      'ec' + 'ff'.repeat(30) + '7f', // order 2
      '00'.repeat(32) // order 4
    ]
    for (const point of points) {
      const a = magicWormhole(code, appId)
      a.start()
      const message = Uint8Array.from(('53' + point).match(/../g), byte => parseInt(byte, 16))
      assert.throws(() => a.finish(message), /prime-order subgroup/)
    }
  })
})
