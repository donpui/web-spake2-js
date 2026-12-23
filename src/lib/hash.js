import hashJs from 'hash.js'
import { toBytes } from './bytes.js'
import { nativeCrypto } from './native.js'

/**
 * Computes a hashed content with the Secure Hash Algorithm 2 (SHA2 / SHA256) algorithm.
 *
 * @param {Buffer} content The content to be hashed.
 * @returns {Buffer} The hashed content.
 */
export function sha256 (content) {
  const input = toBytes(content)
  if (nativeCrypto) {
    return new Uint8Array(nativeCrypto.createHash('sha256').update(input).digest())
  }
  return Uint8Array.from(hashJs.sha256().update(input).digest())
}

/**
 * Computes a hashed content with the Secure Hash Algorithm 2 (SHA2 / SHA512) algorithm.
 *
 * @param {Buffer} content The content to be hashed.
 * @returns {Buffer} The hashed content.
 */
export function sha512 (content) {
  const input = toBytes(content)
  if (nativeCrypto) {
    return new Uint8Array(nativeCrypto.createHash('sha512').update(input).digest())
  }
  return Uint8Array.from(hashJs.sha512().update(input).digest())
}
