# Migrating from 2.x to 3.0

cas-typescript-sdk 3.0 changes how bytes cross the API. Every method that took an `Array<number>` now takes a `Uint8Array` (a Node `Buffer` is one), and every method that returned an `Array<number>` now returns a `Buffer`, including the byte fields of result objects such as `CASx25519SecretPublicKeyResult` and `HpkeKeyResult`. The algorithms, key formats and outputs are unchanged: a key, ciphertext or signature made by 2.x works with 3.0 once it is a `Uint8Array`.

Why: a returned `Buffer` is backed by the native addon's memory, so it is zeroed when it is freed and `fill(0)` clears the only copy. An `Array<number>` lived on the V8 heap, where the garbage collector could copy it and could not be made to wipe it. See [Secret key material](../README.md#secret-key-material) and [Handling secrets](./EXAMPLES.md#handling-secrets).

Strings are unchanged: RSA keys are still PEM strings, and the password hashers still take and return strings.

## Checklist

| You have | Change it to |
| --- | --- |
| `Array.from(encoder.encode(text))` | `encoder.encode(text)` |
| `decoder.decode(new Uint8Array(bytes))` | `decoder.decode(bytes)` |
| `[]` (empty data, AAD or info) | `new Uint8Array(0)` |
| `[1, 2, 3]` | `Uint8Array.of(1, 2, 3)` |
| `new Array(n).fill(0)` | `Buffer.alloc(n)` |
| `[...a, ...b]` | `Buffer.concat([a, b])` |
| `[...bytes]` (a copy) | `Buffer.from(bytes)` |
| `Array.from(nodeBuffer)` (from `node:crypto`) | `nodeBuffer` |
| A 2.x `number[]` you stored, e.g. as JSON | `Buffer.from(storedArray)` |
| Types `Array<number>` / `number[]` | `Uint8Array` for inputs, `Buffer` for results |

Passing a plain array now throws an `Error` whose message contains `TypedArray`, before any cryptography runs. TypeScript reports it at compile time.

## Helpers

The examples use these helpers. Compare them with the 2.x ones:

```typescript
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const toBytes = (text: string): Uint8Array => encoder.encode(text);
const toText = (bytes: Uint8Array): string => decoder.decode(bytes);
```

## Storing and sending bytes

`JSON.stringify` turns a `Buffer` into `{"type":"Buffer","data":[...]}`, not an array. Encode bytes explicitly when you store or send them:

```typescript
const aes = new AESWrapper();
const key = aes.aes256Key();
const sealed = aes.aes256Seal(key, toBytes("This is my secret message"));

const stored = sealed.toString("base64"); // or "hex"
const restored = Buffer.from(stored, "base64");
const plaintext = aes.aes256Open(key, restored);
```

Data that 2.x stored as a JSON number array still decrypts and verifies. Convert it when you read it: `Buffer.from(JSON.parse(json))`.

## Comparing bytes

Two `Buffer`s with the same contents are different objects, so `===` is `false`. Use `a.equals(b)`, or `crypto.timingSafeEqual(a, b)` when either value is secret. To check a MAC tag, use the wrapper's `verify` method instead of comparing tags yourself. In tests, `expect(buffer).toEqual(otherBuffer)` compares contents, but a `Buffer` is not equal to a plain array.

## Wiping secrets

You can now wipe a returned secret, and it is worth doing:

```typescript
const x25519 = new X25519Wrapper();
const alice = x25519.generateSecretAndPublicKey();
const bob = x25519.generateSecretAndPublicKey();
const sharedSecret = x25519.generateSharedSecret(alice.secretKey, bob.publicKey);
// ... derive keys from sharedSecret ...
sharedSecret.fill(0);
alice.secretKey.fill(0);
```

## TypeScript

The published declarations use Node's global `Buffer` type, so your project needs `@types/node`. If the compiler reports `Cannot find name 'Buffer'`, add `"types": ["node"]` to `compilerOptions` (TypeScript 7, which this package builds with, no longer includes `@types` packages automatically).

## Raw native bindings

If you load the generated `index.js` binding directly instead of the wrapper classes, the same change applies: every byte parameter is a `Uint8Array` and every byte result is a `Buffer`.

## Electron and other runtimes without external buffers

Where Node-API refuses external buffers (Electron with the V8 sandbox, for example), napi copies each result into a Node-owned `Buffer`. The API is the same, and `fill(0)` still clears that copy, but the memory is not freed through the native addon's zeroing allocator.
