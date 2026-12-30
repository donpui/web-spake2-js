import { toBytes, concatBytes } from './bytes.js'
import { hmacSha256, hmacSha512 } from './hmac.js'

// RFC 5869 HKDF on top of the given HMAC, called as hmac(content, secret).
function hkdf (hmac, hashLen, salt, ikm, info, length) {
  const blocks = Math.ceil(length / hashLen)
  if (blocks > 255) {
    throw new Error('hkdf: length is too large')
  }

  const saltBytes = toBytes(salt)
  const infoBytes = toBytes(info)
  const prk = hmac(ikm, saltBytes.length ? saltBytes : new Uint8Array(hashLen))

  const okmParts = []
  let previous = new Uint8Array(0)
  for (let index = 1; index <= blocks; index++) {
    previous = hmac(concatBytes(previous, infoBytes, Uint8Array.of(index)), prk)
    okmParts.push(previous)
  }
  return concatBytes(...okmParts).slice(0, length)
}

/**
 * A key derivation function (KDF) based on HMAC with SHA256.
 *
 * @param {Uint8Array|string} salt The salt for the HKDF.
 * @param {Uint8Array|string} ikm The input key material.
 * @param {Uint8Array|string} info The info for the KDF.
 * @param {number} [length=32] The desired output length in bytes.
 * @returns {Uint8Array} The derived key.
 */
export function hkdfSha256 (salt, ikm, info, length = 32) {
  return hkdf(hmacSha256, 32, salt, ikm, info, length)
}

/**
 * A key derivation function (KDF) based on HMAC with SHA512.
 *
 * @param {Uint8Array|string} salt The salt for the HKDF.
 * @param {Uint8Array|string} ikm The input key material.
 * @param {Uint8Array|string} info The info for the KDF.
 * @param {number} [length=64] The desired output length in bytes.
 * @returns {Uint8Array} The derived key.
 */
export function hkdfSha512 (salt, ikm, info, length = 64) {
  return hkdf(hmacSha512, 64, salt, ikm, info, length)
}
