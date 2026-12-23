// Ed25519 group arithmetic on native BigInt: only what Magic Wormhole's SPAKE2
// needs. BigInt operations are not constant-time.
import { fromHex, toBytes, toHex } from './bytes.js'

const P = 2n ** 255n - 19n

/** Order of the prime-order subgroup. */
export const ORDER = 2n ** 252n + 27742317777372353535851937790883648493n

function mod (a) {
  const r = a % P
  return r < 0n ? r + P : r
}

function pow (base, exponent) {
  let result = 1n
  for (let b = mod(base), e = exponent; e > 0n; e >>= 1n) {
    if (e & 1n) result = result * b % P
    b = b * b % P
  }
  return result
}

const invert = a => pow(a, P - 2n)

const D = mod(-121665n * invert(121666n))
const SQRT_MINUS_ONE = pow(2n, (P - 1n) / 4n)

/** Reads big-endian bytes as an unsigned integer. */
export function bytesToBigInt (bytes) {
  return BigInt('0x0' + toHex(bytes))
}

// Points are in extended coordinates: x = X/Z, y = Y/Z, xy = T/Z.
class Point {
  constructor (X, Y, Z, T) {
    this.X = X
    this.Y = Y
    this.Z = Z
    this.T = T
  }

  // RFC 8032 section 5.1.4. The formula is complete, so it also doubles.
  add (other) {
    const a = mod((this.Y - this.X) * (other.Y - other.X))
    const b = mod((this.Y + this.X) * (other.Y + other.X))
    const c = mod(2n * this.T * other.T % P * D)
    const d = mod(2n * this.Z * other.Z)
    const e = b - a
    const f = d - c
    const g = d + c
    const h = b + a
    return new Point(mod(e * f), mod(g * h), mod(f * g), mod(e * h))
  }

  neg () {
    return new Point(mod(-this.X), this.Y, this.Z, mod(-this.T))
  }

  // Double-and-add-always, so the sequence of point operations does not depend
  // on the scalar. The scalar must be in [0, ORDER].
  mul (scalar) {
    if (scalar < 0n || scalar > ORDER) throw new Error('Ed25519 scalar is out of range')
    let result = IDENTITY
    for (let bit = 252n; bit >= 0n; bit--) {
      const doubled = result.add(result)
      const added = doubled.add(this)
      result = (scalar >> bit) & 1n ? added : doubled
    }
    return result
  }

  isIdentity () {
    return this.X === 0n && this.Y === this.Z
  }
}

const IDENTITY = new Point(0n, 1n, 1n, 0n)

/** Encodes a point as RFC 8032 does: little-endian y with the sign of x on top. */
export function encodePoint (point) {
  const inverse = invert(point.Z)
  const x = mod(point.X * inverse)
  const y = mod(point.Y * inverse)
  const value = ((x & 1n) << 255n) | y
  return fromHex(value.toString(16).padStart(64, '0')).reverse()
}

/** Decodes a canonical point encoding. Does not check subgroup membership. */
export function decodePoint (value) {
  const bytes = toBytes(value)
  if (bytes.length !== 32) throw new Error('invalid Ed25519 point length')

  const encoded = bytesToBigInt(Uint8Array.from(bytes).reverse())
  const sign = encoded >> 255n
  const y = encoded & ((1n << 255n) - 1n)
  if (y >= P) throw new Error('non-canonical Ed25519 point')

  // x^2 = (y^2 - 1) / (d y^2 + 1)
  const xx = mod((y * y - 1n) * invert(D * y % P * y + 1n))
  let x = pow(xx, (P + 3n) / 8n)
  if (x * x % P !== xx) x = x * SQRT_MINUS_ONE % P
  if (x * x % P !== xx || (x === 0n && sign === 1n)) throw new Error('invalid Ed25519 point')
  if ((x & 1n) !== sign) x = P - x
  return new Point(x, y, 1n, x * y % P)
}

/** The standard generator. */
export const BASE = decodePoint(fromHex('58' + '66'.repeat(31)))
