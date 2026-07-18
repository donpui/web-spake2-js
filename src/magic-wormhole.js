import BN from 'bn.js'

import { CURVES, Elliptic } from './lib/elliptic.js'
import { sha256 } from './lib/hash.js'
import { hkdfSha256 } from './lib/kdf.js'
import { randomInteger } from './lib/random.js'
import { concatBytes, equalBytes, toBytes, toHex } from './lib/bytes.js'

// python-spake2 derives this point from the public seed "symmetric". Magic
// Wormhole uses it for both peers; it is not RFC 9382's M or N.
const WORMHOLE_S = '6f00dae87c1be1a73b5922ef431cd8f57879569c222d22b1cd71e8546ab8e6f1'
const SIDE_SYMMETRIC = 0x53 // ASCII "S"

const curve = new Elliptic(CURVES.ed25519)
const S = curve.decodePoint(WORMHOLE_S)

function compareBytes (a, b) {
  const length = Math.min(a.length, b.length)
  for (let i = 0; i < length; i++) {
    if (a[i] !== b[i]) return a[i] - b[i]
  }
  return a.length - b.length
}

function passwordToScalar (password) {
  const expanded = hkdfSha256(
    new Uint8Array(0),
    password,
    'SPAKE2 pw',
    curve.scalarLength + 16
  )
  return new BN(toHex(expanded), 16).mod(curve.p)
}

function normalizeScalar (scalar) {
  if (scalar === undefined) return randomInteger(new BN(0), curve.p)
  const value = BN.isBN(scalar)
    ? scalar.clone()
    : (typeof scalar === 'string' ? new BN(scalar, 16) : new BN(toHex(toBytes(scalar)), 16))
  if (value.isNeg() || value.gte(curve.p)) throw new Error('ephemeral scalar is out of range')
  return value
}

function decodeWormholePoint (bytes) {
  const point = curve.decodePoint(bytes)
  if (!equalBytes(curve.encodePoint(point), bytes)) {
    throw new Error('non-canonical Magic Wormhole SPAKE2 point')
  }
  if (point.isInfinity() || !point.mul(curve.p).isInfinity()) {
    throw new Error('Magic Wormhole SPAKE2 point is not in the prime-order subgroup')
  }
  return point
}

/**
 * Magic Wormhole's deployed, symmetric python-spake2 profile.
 *
 * This profile predates RFC 9382 and is intentionally separate from the
 * RFC-oriented spake2() API. The password is the complete Wormhole code and
 * idSymmetric is the application's appid.
 */
class MagicWormholeSPAKE2 {
  constructor (password, idSymmetric, ephemeralScalar) {
    if (password === undefined) throw new Error('Magic Wormhole code is required')
    if (idSymmetric === undefined) throw new Error('Magic Wormhole appid is required')

    this.password = toBytes(password).slice()
    this.idSymmetric = toBytes(idSymmetric).slice()
    this.w = passwordToScalar(this.password)
    this.x = normalizeScalar(ephemeralScalar)
    this.started = false
    this.finished = false
  }

  start () {
    if (this.started) throw new Error('Magic Wormhole SPAKE2 start() may only be called once')
    this.started = true

    const point = curve.P.mul(this.x).add(S.mul(this.w))
    this.outboundMessage = curve.encodePoint(point)
    return concatBytes(Uint8Array.from([SIDE_SYMMETRIC]), this.outboundMessage)
  }

  finish (incomingSideAndMessage) {
    if (!this.started) throw new Error('Magic Wormhole SPAKE2 start() must be called before finish()')
    if (this.finished) throw new Error('Magic Wormhole SPAKE2 finish() may only be called once')
    this.finished = true

    const incoming = toBytes(incomingSideAndMessage)
    if (incoming.length !== 33 || incoming[0] !== SIDE_SYMMETRIC) {
      throw new Error('invalid Magic Wormhole SPAKE2 message')
    }

    const peerMessage = incoming.subarray(1)
    const peerPoint = decodeWormholePoint(peerMessage)
    if (equalBytes(peerMessage, this.outboundMessage)) {
      throw new Error('reflected Magic Wormhole SPAKE2 message')
    }

    const unblinded = peerPoint.add(S.mul(this.w).neg())
    const sharedPoint = unblinded.mul(this.x)
    const sharedPointBytes = curve.encodePoint(sharedPoint)
    const [firstMessage, secondMessage] = compareBytes(this.outboundMessage, peerMessage) <= 0
      ? [this.outboundMessage, peerMessage]
      : [peerMessage, this.outboundMessage]

    return sha256(concatBytes(
      sha256(this.password),
      sha256(this.idSymmetric),
      firstMessage,
      secondMessage,
      sharedPointBytes
    ))
  }
}

function magicWormhole (password, appId) {
  return new MagicWormholeSPAKE2(password, appId)
}

export { MagicWormholeSPAKE2, magicWormhole, WORMHOLE_S }
