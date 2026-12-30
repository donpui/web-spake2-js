import assert from 'node:assert/strict'
import { it } from 'node:test'
import {
  spake2, spake2Plus, ClientSPAKE2State, ServerSPAKE2State,
  ClientSPAKE2PlusState, ServerSPAKE2PlusState, ClientSharedSecret, ServerSharedSecret
} from '../../../src/index.js'

function restore (Type, state) {
  const saved = structuredClone(state.save())
  const restored = Type.load(saved)
  assert.ok(restored instanceof Type)
  assert.deepEqual(restored.save(), saved)
  return restored
}

for (const [factory, Client, Server] of [
  [spake2, ClientSPAKE2State, ServerSPAKE2State],
  [spake2Plus, ClientSPAKE2PlusState, ServerSPAKE2PlusState]
]) {
  it(`${factory.name} resumes both roles before and after finish`, async () => {
    const protocol = factory({ mhf: { n: 16, r: 1, p: 1 }, kdf: { AAD: 'example' } })
    const verifier = await protocol.computeVerifier('password', 'salt', 'alice', 'bob')
    const client = await protocol.startClient('alice', 'bob', 'password', 'salt')
    const server = await protocol.startServer('alice', 'bob', verifier)
    const a = restore(Client, client)
    const b = restore(Server, server)
    assert.deepEqual(a.getMessage(), client.getMessage())
    assert.deepEqual(b.getMessage(), server.getMessage())
    const clientSecret = a.finish(b.getMessage())
    const serverSecret = b.finish(a.getMessage())
    const left = restore(ClientSharedSecret, clientSecret)
    const right = restore(ServerSharedSecret, serverSecret)
    left.verify(serverSecret.getConfirmation())
    right.verify(clientSecret.getConfirmation())
    assert.deepEqual(left.toUint8Array(), right.toUint8Array())
    assert.deepEqual(left.toKeBuffer(), clientSecret.toBuffer())
    assert.deepEqual(right.getTranscriptHash(), serverSecret.getTranscriptHash())
  })
  it(`${factory.name} preserves binary inputs through JSON and detached loaders`, async () => {
    const protocol = factory({
      mhf: { n: 16, r: 1, p: 1 },
      kdf: { AAD: new Uint8Array([0, 255, 42]) },
      context: new Uint8Array([128, 0, 1]).buffer
    })
    const alice = new Uint8Array([0, 65, 255])
    const bob = new Uint8Array([128, 66]).buffer
    const verifier = await protocol.computeVerifier('password', 'salt', alice, bob)
    const client = await protocol.startClient(alice, bob, 'password', 'salt')
    const server = await protocol.startServer(alice, bob, verifier)
    const roundTrip = state => JSON.parse(JSON.stringify(state.save()))
    const a = Client.load(roundTrip(client))
    const b = Server.load(roundTrip(server))
    const x = client.getMessage()
    const y = server.getMessage()
    assert.deepEqual(a.getMessage(), x)
    assert.deepEqual(b.getMessage(), y)
    const expected = client.finish(y)
    const peer = server.finish(x)
    const left = a.finish(y)
    const right = b.finish(x)
    assert.deepEqual(left.getTranscriptHash(), expected.getTranscriptHash())
    assert.deepEqual(right.getTranscriptHash(), peer.getTranscriptHash())
    const loadClient = ClientSharedSecret.load
    const loadServer = ServerSharedSecret.load
    const restored = loadClient(roundTrip(left))
    const restoredPeer = loadServer(roundTrip(right))
    assert.ok(restored instanceof ClientSharedSecret)
    assert.ok(restoredPeer instanceof ServerSharedSecret)
    peer.verify(restored.getConfirmation())
    expected.verify(restoredPeer.getConfirmation())
    assert.deepEqual(restored.toUint8Array(), expected.toUint8Array())
    assert.deepEqual(restoredPeer.toUint8Array(), peer.toUint8Array())
  })
}
