web-spake2-js
===

The SPAKE2, SPAKE2+ password-authenticated key-exchange algorithm, in Javascript.

The package also exposes a separate `magicWormhole()` implementation of the
legacy symmetric SPAKE2 profile deployed by Magic Wormhole. That wire protocol
is not RFC 9382: it uses a different blinding point, password-to-scalar
function, transcript, message prefix, and 32-byte key output. Do not pass its
messages to the RFC-oriented `spake2()` API.

This is updated original implementation of https://github.com/niomon/spake2-js by Samuel Tang <samueltangz613@gmail.com>

Implementation based on:
- [RFC 9382 – SPAKE2](https://www.rfc-editor.org/rfc/rfc9382)
- [RFC 9383 – SPAKE2+](https://www.rfc-editor.org/rfc/rfc9383)

### Why:
- need to work in web browser
- original code last updated +6 years

### Note: 
- A lot of code refactored with help of AI
- RFC 9382's SHA-256 ciphersuite outputs the 16-byte `Ke`; use
  `getTranscriptHash()` only when the full transcript hash is explicitly
  needed.

## Versions

The first Git release is [v1.1.0](https://github.com/donpui/web-spake2-js/tree/v1.1.0)
at [`2955438`](https://github.com/donpui/web-spake2-js/commit/2955438df77ca0a623563f1d75d7eafa3e8ac43b).
It includes private Magic Wormhole exchange state, explicit `destroy()` for
abandoned handshakes and JSON persistence for SPAKE2 and SPAKE2+.

Some earlier untagged commits also reported `1.1.0` in `package.json`.
Use the resolved Git commit to identify those installs. For future releases,
update the package version before tagging the tested commit as `vX.Y.Z`.
Keep existing tags fixed and use a new version for subsequent changes.

## Security

This library has not had a formal cryptographic audit. The Magic Wormhole
implementation uses JavaScript BigInt arithmetic, which can vary in execution
time. Cleanup reduces how long secrets remain accessible, but JavaScript
cannot guarantee memory erasure.

The [Magic Wormhole hardening plan](WORMHOLE-HARDENING.md) recommends
evaluating libsodium WebAssembly inside the app’s existing transfer worker.
It describes the expected benefits, limits and checks required before adoption.

## Documentation:

[Usage Readme](USAGE.md)
