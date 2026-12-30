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
}
