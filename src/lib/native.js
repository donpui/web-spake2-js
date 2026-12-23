// Node's crypto module where there is one, otherwise undefined. It is looked up
// at run time instead of imported so that browser bundlers have nothing to
// resolve or polyfill.
export const nativeCrypto = globalThis.process?.getBuiltinModule?.('node:crypto')
