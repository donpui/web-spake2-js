import BN from 'bn.js'
import { toHex } from './bytes.js'

function randomBytes (size) {
  return globalThis.crypto.getRandomValues(new Uint8Array(size))
}

/**
 * Generates a random integer in `[l, r)`.
 *
 * @param {BN} l The lower bound of the random number.
 * @param {BN} r The upper bound of the random number.
 * @returns {BN} A cryptographically-random integer.
 */
export function randomInteger (l, r) {
  const range = r.sub(l)
  if (range.lten(0)) throw new Error('random integer range must be positive')

  const bitLength = range.subn(1).bitLength()
  const size = Math.max(1, Math.ceil(bitLength / 8))
  const excessBits = size * 8 - bitLength

  // Rejection sampling is required here: reducing a random integer modulo
  // the range introduces bias unless the range is a power of two.
  while (true) {
    const bytes = randomBytes(size)
    if (excessBits > 0) bytes[0] &= 0xff >>> excessBits
    const candidate = new BN(toHex(bytes), 16)
    if (candidate.lt(range)) return candidate.add(l)
  }
}
