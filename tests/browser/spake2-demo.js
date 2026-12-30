import { sha256, sha512 } from '../../src/lib/hash.js'
import { hmacSha256, hmacSha512 } from '../../src/lib/hmac.js'
import { magicWormhole, spake2Plus } from '../../src/index.js'

function toHex (bytes) {
  let out = ''
  for (const byte of bytes) {
    out += byte.toString(16).padStart(2, '0')
  }
  return out
}

async function run () {
  const options = {
    suite: 'P256-SHA256-HKDF-SHA256-HMAC-SHA256',
    mhf: { n: 32768, r: 8, p: 1 },
    kdf: { AAD: 'browser-demo' }
  }

  const password = 'correct horse battery staple'
  const salt = 'browser-salt'
  const clientId = 'client'
  const serverId = 'server'

  const s = spake2Plus(options)
  const verifier = await s.computeVerifier(password, salt, clientId, serverId)

  const client = await s.startClient(clientId, serverId, password, salt)
  const X = client.getMessage()

  const server = await s.startServer(clientId, serverId, verifier)
  const Y = server.getMessage()

  const serverSecret = server.finish(X)
  const clientSecret = client.finish(Y)

  serverSecret.verify(clientSecret.getConfirmation())
  const shared = clientSecret.toUint8Array()

  window.__spake2SharedKeyHex = toHex(shared)

  const appId = 'lothar.com/wormhole/text-or-file-xfer'
  const wormholeA = magicWormhole('7-correct-horse-battery-staple', appId)
  const wormholeB = magicWormhole('7-correct-horse-battery-staple', appId)
  const pakeA = wormholeA.start()
  const pakeB = wormholeB.start()
  const wormholeKeyA = wormholeA.finish(pakeB)
  const wormholeKeyB = wormholeB.finish(pakeA)
  if (toHex(wormholeKeyA) !== toHex(wormholeKeyB)) {
    throw new Error('Magic Wormhole SPAKE2 keys do not match')
  }
  window.__wormholeSharedKeyHex = toHex(wormholeKeyA)
}

window.runSpake2Demo = run

window.hashDemo = (data, key) => [
  sha256(data), sha512(data), hmacSha256(data, key), hmacSha512(data, key)
].map(toHex)
