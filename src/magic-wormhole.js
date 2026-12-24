import { BASE, ORDER, bytesToBigInt, decodePoint, encodePoint } from './lib/ed25519.js'
import { sha256 } from './lib/hash.js'
import { hkdfSha256 } from './lib/kdf.js'
import { concatBytes, equalBytes, fromHex, toBytes } from './lib/bytes.js'

// python-spake2 derives this point from the public seed "symmetric". Magic
// Wormhole uses it for both peers; it is not RFC 9382's M or N.
const WORMHOLE_S = '6f00dae87c1be1a73b5922ef431cd8f57879569c222d22b1cd71e8546ab8e6f1'
const SIDE_SYMMETRIC = 0x53 // ASCII "S"

const S = decodePoint(fromHex(WORMHOLE_S))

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
    48 // scalar length + 16, so that the reduction below is unbiased
  )
  try {
    return bytesToBigInt(expanded) % ORDER
  } finally {
    expanded.fill(0)
  }
}

function randomScalar () {
  // Rejection sampling: reducing modulo the order would introduce bias.
  while (true) {
    const bytes = globalThis.crypto.getRandomValues(new Uint8Array(32))
    bytes[0] &= 0x1f // the order is 253 bits long
    const candidate = bytesToBigInt(bytes)
    if (candidate < ORDER) return candidate
  }
}

// Accepts a bigint, a bn.js instance, a hexadecimal string or big-endian bytes.
function normalizeScalar (scalar) {
  if (scalar === undefined) return randomScalar()
  let value
  if (typeof scalar === 'bigint') {
    value = scalar
  } else if (typeof scalar === 'string' || typeof scalar?.toArrayLike === 'function') {
    const hex = scalar.toString(16)
    if (!/^-?[0-9a-f]+$/i.test(hex)) throw new Error('ephemeral scalar is not hexadecimal')
    value = hex.startsWith('-') ? -BigInt('0x' + hex.slice(1)) : BigInt('0x' + hex)
  } else {
    value = bytesToBigInt(toBytes(scalar))
  }
  if (value < 0n || value >= ORDER) throw new Error('ephemeral scalar is out of range')
  return value
}

function decodeWormholePoint (bytes) {
  const point = decodePoint(bytes) // rejects non-canonical encodings
  if (point.isIdentity() || !point.mul(ORDER).isIdentity()) {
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
  #passwordHash
  #idHash
  #w
  #x
  #outboundMessage
  #finished = false

  constructor (password, idSymmetric, ephemeralScalar) {
    const code = toBytes(password)
    const appId = toBytes(idSymmetric)
    if (!code.length) throw new Error('Magic Wormhole code is required')
    if (!appId.length) throw new Error('Magic Wormhole appid is required')

    this.#x = normalizeScalar(ephemeralScalar)
    this.#w = passwordToScalar(code)
    this.#passwordHash = sha256(code)
    this.#idHash = sha256(appId)
  }

  // Also usable by a caller abandoning the exchange before finish(). BigInt
  // storage is managed by the runtime, so we can only release those references.
  destroy () {
    this.#finished = true
    this.#passwordHash?.fill(0)
    this.#passwordHash = this.#idHash = this.#outboundMessage = undefined
    this.#x = this.#w = undefined
  }

  start () {
    if (this.#finished || this.#outboundMessage) throw new Error('Magic Wormhole SPAKE2 start() may only be called once')
    const point = BASE.mul(this.#x).add(S.mul(this.#w))
    this.#outboundMessage = encodePoint(point)
    return concatBytes(Uint8Array.from([SIDE_SYMMETRIC]), this.#outboundMessage)
  }

  finish (incomingSideAndMessage) {
    if (this.#finished) throw new Error('Magic Wormhole SPAKE2 finish() may only be called once')
    if (!this.#outboundMessage) throw new Error('Magic Wormhole SPAKE2 start() must be called before finish()')
    this.#finished = true
    try {
      return this.#deriveKey(incomingSideAndMessage)
    } finally {
      this.destroy()
    }
  }

  #deriveKey (incomingSideAndMessage) {
    const incoming = toBytes(incomingSideAndMessage)
    if (incoming.length !== 33 || incoming[0] !== SIDE_SYMMETRIC) {
      throw new Error('invalid Magic Wormhole SPAKE2 message')
    }

    const peerMessage = incoming.subarray(1)
    const peerPoint = decodeWormholePoint(peerMessage)
    if (equalBytes(peerMessage, this.#outboundMessage)) {
      throw new Error('reflected Magic Wormhole SPAKE2 message')
    }

    const unblinded = peerPoint.add(S.mul(this.#w).neg())
    const sharedPoint = unblinded.mul(this.#x)
    const sharedPointBytes = encodePoint(sharedPoint)
    const [firstMessage, secondMessage] = compareBytes(this.#outboundMessage, peerMessage) <= 0
      ? [this.#outboundMessage, peerMessage]
      : [peerMessage, this.#outboundMessage]

    const transcript = concatBytes(
      this.#passwordHash,
      this.#idHash,
      firstMessage,
      secondMessage,
      sharedPointBytes
    )
    try {
      return sha256(transcript)
    } finally {
      transcript.fill(0)
      sharedPointBytes.fill(0)
    }
  }
}

function magicWormhole (password, appId) {
  return new MagicWormholeSPAKE2(password, appId)
}

export { MagicWormholeSPAKE2, magicWormhole, WORMHOLE_S }
