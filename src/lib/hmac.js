import { hmac } from '@noble/hashes/hmac.js'
import { sha256, sha512 } from '@noble/hashes/sha2.js'
import { toBytes } from './bytes.js'
import { nativeCrypto } from './native.js'

/**
 * Computes a key-hashed content with the Secure Hash Algorithm 2 (SHA2 / SHA256) algorithm.
 *
 * @param {Uint8Array|string} content The content to be hashed.
 * @param {Uint8Array|string} secret The secret key to compute the hash.
 * @returns {Uint8Array} The key-hashed content.
 */
export function hmacSha256 (content, secret) {
  const data = toBytes(content)
  const key = toBytes(secret)
  if (nativeCrypto) {
    return new Uint8Array(nativeCrypto.createHmac('sha256', key).update(data).digest())
  }
  return hmac(sha256, key, data)
}

/**
 * Computes a key-hashed content with the Secure Hash Algorithm 2 (SHA2 / SHA512) algorithm.
 *
 * @param {Uint8Array|string} content The content to be hashed.
 * @param {Uint8Array|string} secret The secret key to compute the hash.
 * @returns {Uint8Array} The key-hashed content.
 */
export function hmacSha512 (content, secret) {
  const data = toBytes(content)
  const key = toBytes(secret)
  if (nativeCrypto) {
    return new Uint8Array(nativeCrypto.createHmac('sha512', key).update(data).digest())
  }
  return hmac(sha512, key, data)
}
