# Magic Wormhole timing and memory hardening

**Recommendation.** Prototype a reviewed libsodium WebAssembly (WASM)
backend for Magic Wormhole’s secret scalar arithmetic. Run it inside the
existing per-transfer worker in `wormhole-send`. Keep the JavaScript backend
available to existing callers while the prototype is evaluated.

**Current implementation.** The app already isolates transfers in a worker.
Its [worker entry point](https://github.com/donpui/wormhole-send/blob/main/web/transfer.worker.js)
runs the handshake, mailbox, relay and record encryption in JavaScript.
The page handles the code, text, file selection and WebRTC. The worker writes
to a file handle when available or sends a completed Blob to the page for
download. Neither repository currently ships this WASM backend.

This plan covers the `web-spake2-js/magic-wormhole` entry point and the
`wormhole-send` application. The RFC 9382 and RFC 9383 APIs are outside its scope.

## What WASM could improve

| Risk | Proposed control | Remaining limitation |
| --- | --- | --- |
| Execution time varies with secret values | Move secret scalar arithmetic out of JavaScript and review the compiled backend | Browser engines and processors can still introduce timing differences |
| Secrets outlive a transfer | Give every mutable secret buffer an owner and an explicit cleanup point | Strings, BigInts, runtime copies and crash dumps cannot be reliably wiped |
| Application code accidentally exposes keys | Keep keys in the worker and expose operations through opaque session handles | Compromised page code can still see user input and plaintext or request operations |

The fixed iteration count in [Ed25519 multiplication](src/lib/ed25519.js)
does not make [BigInt operations constant-time](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/BigInt#cryptography).
The [WebAssembly project](https://github.com/WebAssembly/constant-time/blob/main/proposals/constant-time/Overview.md)
also describes the limits of timing guarantees. Neither a backend change
nor a passing interoperability test establishes constant-time execution.

### What stays exposed

An extension with page access can still read a displayed code or change the
interface. A compromised deployment can replace the worker or the module.
WASM does not authenticate the recipient’s identity, protect a leaked code,
hide network metadata or provide anonymity. Keep the existing advice about
sensitive transfers. Peer verification over a trusted channel and deployment
integrity address separate risks and should proceed independently.

## Phase 1 — finish the key cleanup

**Implemented in this library.** The [Wormhole exchange](src/magic-wormhole.js)
keeps private fields, retains a password hash instead of the original code,
and clears owned buffers and releases scalar references when `finish()` succeeds
or throws. Callers can use `destroy()` to abandon an exchange. The password
hash is sensitive and must stay out of logs. The returned session key belongs
to the caller.

The first tagged version with this cleanup API is
[v1.1.0](https://github.com/donpui/web-spake2-js/tree/v1.1.0) (`2955438`).
The older `61a8faf` snapshot has the same package version string but lacks
`destroy()`. Check the resolved Git commit in the app’s lockfile. With the
tagged implementation, `discardPake()` can drop the reference and call
`destroy()` without reaching into library fields. Repeated disposal is safe.
This covers exchange state only. The caller still owns the returned key.

**Proposed follow-up**

| Owner | Material | Cleanup point |
| --- | --- | --- |
| Library [HKDF](src/lib/kdf.js) | Extracted key, expansion blocks and temporary concatenations | In `finally`, after copying the requested output into independent storage |
| Library [Wormhole exchange](src/magic-wormhole.js) | Locally encoded code bytes and random scalar candidates | Immediately after conversion, including rejected candidates |
| App `src/wormhole.js` | Derived phase keys and verifier bytes | After each encryption, decryption or verifier conversion |
| App `src/send.js` and `src/recv.js` | Shared key and derived transit key | After the last required acknowledgement, error or cancellation message, and after transit setup has consumed its key |
| App `src/transit.js` | Read and write keys | On connection disposal, including failed setup, disconnect and cancellation |

Use `fill(0)` on owned byte arrays. Never wipe a borrowed buffer or an
overlapping view of a live key. Avoid converting secret bytes to hex strings.
Make disposal safe to repeat and stop pending operations before wiping their
inputs. A received file offer still needs the session after `receive()`
returns. Keep it alive until save, rejection or cancellation finishes.

**Acceptance checks.** Test successful transfers, wrong codes, rejected
verification, timeout, cancellation, relay failure, rejected offers and
storage errors. Check that owned buffers are zeroed, caller buffers remain
intact and disposed sessions reject further operations.

## Phase 2 — prototype libsodium WASM

Evaluate [libsodium-wrappers-sumo](https://github.com/jedisct1/libsodium.js)
behind a separate asynchronous initializer. Keep the existing synchronous
factory available to current callers. A caller selecting WASM should get
an initialization error if that backend cannot load. Verify which backend
actually ran, since the distribution also includes JavaScript.

| Existing operation | Candidate libsodium API |
| --- | --- |
| Canonical point and subgroup checks | `crypto_core_ed25519_is_valid_point` |
| Point addition and subtraction | `crypto_core_ed25519_add`, `crypto_core_ed25519_sub` |
| Base and arbitrary point multiplication | `crypto_scalarmult_ed25519_base_noclamp`, `crypto_scalarmult_ed25519_noclamp` |
| Password scalar reduction | `crypto_core_ed25519_scalar_reduce` |

Confirm these exports in the chosen build. Pin the wrapper and verify its
embedded **libsodium version is newer than 1.0.20**. The upstream
[point arithmetic documentation](https://doc.libsodium.org/advanced/point-arithmetic)
describes a subgroup validation issue in earlier versions. Check scalar
widths, byte order, zero handling and error returns against the existing
profile. Keep secret scalar conversions out of JavaScript BigInt.

Inspect the wrapper's allocation and copying behavior. Wipe owned JS arrays
and use [sodium_memzero](https://doc.libsodium.org/memory_management) for
WASM allocations under our control. If the wrapper cannot expose the required
cleanup or distinguish WASM from its fallback, evaluate a small WASM-only
binding. A Rust implementation would also require review of the compiled
artifact. [WebCrypto's Ed25519 interface](https://www.w3.org/TR/webcrypto/)
provides signatures without the point arithmetic this protocol needs.

### Where the keys live

An arithmetic-only prototype still returns a session key to the JavaScript
caller. It can reduce reliance on BigInt without changing that API. Measure
which secrets cross the binding and how many copies it creates.

For stronger isolation, evaluate a separate session API that owns the
handshake, key derivation and record encryption in one module instance.
The worker would refer to the session by an opaque handle and request
protocol operations. Keep raw key exports and memory views out of that API.
JavaScript with access to [WASM memory](https://developer.mozilla.org/en-US/docs/WebAssembly/Reference/JavaScript_interface/Memory)
can read its bytes. A handle limits accidental exposure but cannot defend
against a compromised host. Dispose of the session on every exit path.

## Phase 3 — verify before switching

- Run the [Python-derived vectors and rejection tests](https://github.com/donpui/web-spake2-js/blob/main/tests/unit/index/magic-wormhole.spec.js)
  against both backends. Preserve the symmetric point, full code and app ID,
  33-byte prefixed messages, transcript ordering and 32-byte key.
- Test fresh exchanges with [python-spake2](https://github.com/warner/python-spake2)
  and both directions of encrypted version confirmation, text and file transfer.
  Follow the [Magic Wormhole client protocol](https://github.com/magic-wormhole/magic-wormhole-protocols/blob/main/client-protocol.md).
- Exercise Node, Bun, Chromium, Firefox and Safari, including iOS. Test a
  missing WASM asset, blocked compilation and interrupted initialization.
  No transfer should proceed after backend initialization fails.
- Measure compressed download size, cold startup, memory and transfer speed
  on mobile. The app disables code splitting in `vite.config.js`. Verify
  the production output before assuming a dynamic import reduces startup cost.
- Test the deployed Content Security Policy. If required, allow
  [`'wasm-unsafe-eval'`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/script-src#unsafe_webassembly_execution)
  only where compilation runs. Keep scripts and workers self-hosted and
  avoid granting general `'unsafe-eval'`.

## Phase 4 — integrate with the existing worker

1. Pin the reviewed package and compiled asset. Record the source version,
   build toolchain and artifact digest so another maintainer can reproduce
   and check the build. Include the wrapper and its dependencies in review.
2. Instantiate inside the worker. Confirm the selected backend is ready before
   displaying a code or joining a mailbox. If WASM was explicitly requested,
   surface initialization failures without silently switching to JavaScript.
3. Test the [worker script’s own HTTP policy](https://developer.mozilla.org/en-US/docs/Web/API/Web_Workers_API/Using_web_workers#content_security_policy).
   The app currently generates one policy for all responses on compatible
   hosts. Split the worker policy from the page policy before granting a
   compilation exception. GitHub Pages ignores the generated `_headers` file.
4. Preserve version confirmation, optional verifier approval and the existing
   WebRTC bridge. Check that worker messages and logs never include raw keys
   or module memory. Test direct transfers and relay fallback.
5. Clean up before reporting completion or failure. On cancellation, allow
   bounded time for cleanup. [Forced termination](https://developer.mozilla.org/en-US/docs/Web/API/Worker/terminate)
   may skip cleanup, so record that outcome as unconfirmed erasure.

Keep the prototype opt-in until compatibility, cleanup, deployment and
performance checks pass. Request independent review of the implementation
and compiled artifact before changing the default or making stronger claims.
