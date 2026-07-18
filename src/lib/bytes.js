import { Buffer } from 'buffer'

let TextEncoderCtor = typeof globalThis !== 'undefined' ? globalThis.TextEncoder : undefined
let TextDecoderCtor = typeof globalThis !== 'undefined' ? globalThis.TextDecoder : undefined

try {
  if (!TextEncoderCtor || !TextDecoderCtor) {
    const util = await import('util')
    TextEncoderCtor = TextEncoderCtor || util.TextEncoder
    TextDecoderCtor = TextDecoderCtor || util.TextDecoder
  }
} catch {
  // util module not available (e.g. in browser) – ignore
}

const encoder = TextEncoderCtor ? new TextEncoderCtor() : null
const decoder = TextDecoderCtor ? new TextDecoderCtor() : null

function hasBuffer () {
  return typeof Buffer !== 'undefined'
}

export function toBytes (value) {
  if (value instanceof Uint8Array) return value
  if (value instanceof ArrayBuffer) return new Uint8Array(value)
  if (Array.isArray(value)) return Uint8Array.from(value)
  if (hasBuffer() && Buffer.isBuffer && Buffer.isBuffer(value)) return new Uint8Array(value)
  if (value === undefined || value === null) return new Uint8Array(0)
  if (typeof value === 'string') {
    if (encoder) return encoder.encode(value)
    if (hasBuffer()) return new Uint8Array(Buffer.from(value, 'utf8'))
  }
  return Uint8Array.from(value)
}

export function concatBytes (...arrays) {
  const totalLength = arrays.reduce((sum, arr) => sum + arr.length, 0)
  const out = new Uint8Array(totalLength)
  let offset = 0
  for (const arr of arrays) {
    out.set(arr, offset)
    offset += arr.length
  }
  return out
}

function encodeLengthLE (length) {
  let value = BigInt(length)
  const out = new Uint8Array(8)
  for (let i = 0; i < 8; i++) {
    out[i] = Number(value & 0xffn)
    value >>= 8n
  }
  return out
}

export function concatLengthPrefixed (...values) {
  const pieces = []
  for (const value of values) {
    const bytes = toBytes(value)
    pieces.push(encodeLengthLE(bytes.length))
    pieces.push(bytes)
  }
  return concatBytes(...pieces)
}

export function equalBytes (a, b) {
  const aa = toBytes(a)
  const bb = toBytes(b)
  if (aa.length !== bb.length) return false
  let diff = 0
  for (let i = 0; i < aa.length; i++) {
    diff |= aa[i] ^ bb[i]
  }
  return diff === 0
}

export function toHex (bytes) {
  const arr = toBytes(bytes)
  let out = ''
  for (let i = 0; i < arr.length; i++) {
    out += arr[i].toString(16).padStart(2, '0')
  }
  return out
}

export function fromHex (hex) {
  const normalized = hex.trim().toLowerCase()
  if (normalized.length % 2 !== 0 || !/^[0-9a-f]*$/.test(normalized)) {
    throw new Error('invalid hexadecimal string')
  }
  const out = new Uint8Array(normalized.length / 2)
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(normalized.substr(i * 2, 2), 16)
  }
  return out
}

export function bufferFrom (bytes) {
  const arr = toBytes(bytes)
  if (hasBuffer()) return Buffer.from(arr)
  return Uint8Array.from(arr)
}

export function bytesToString (bytes) {
  const arr = toBytes(bytes)
  if (decoder) return decoder.decode(arr)
  if (hasBuffer()) return Buffer.from(arr).toString('utf8')
  throw new Error('TextDecoder is not available in this environment')
}
