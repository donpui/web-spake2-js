import { sha256 as nobleSha256, sha512 as nobleSha512 } from '@noble/hashes/sha2.js'
import { toBytes } from './bytes.js'
import { nativeCrypto } from './native.js'

/**
 * Computes a hashed content with the Secure Hash Algorithm 2 (SHA2 / SHA256) algorithm.
 *
 * @param {Uint8Array|string} content The content to be hashed.
 * @returns {Uint8Array} The hashed content.
 */
export function sha256 (content) {
  const input = toBytes(content)
  if (nativeCrypto) {
    return new Uint8Array(nativeCrypto.createHash('sha256').update(input).digest())
  }
  return nobleSha256(input)
}

/**
 * Computes a hashed content with the Secure Hash Algorithm 2 (SHA2 / SHA512) algorithm.
 *
 * @param {Uint8Array|string} content The content to be hashed.
 * @returns {Uint8Array} The hashed content.
 */
export function sha512 (content) {
  const input = toBytes(content)
  if (nativeCrypto) {
    return new Uint8Array(nativeCrypto.createHash('sha512').update(input).digest())
  }
  return nobleSha512(input)
}
