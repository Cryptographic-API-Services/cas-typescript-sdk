import { expect, test } from "@playwright/test";
import { AESWrapper, CasErrorCode, isCasError, X25519Wrapper } from "../src-ts/index";

// Bytes cross the FFI as Uint8Array in and Buffer out (#210). A returned Buffer is
// backed by the Rust allocation, so fill(0) wipes the only copy instead of one of
// several the V8 GC may have made of an Array<number>.

const plaintext = new TextEncoder().encode("WelcomeHome");

test.describe("Byte buffers across the FFI", () => {
  test("returns Buffers, including inside result objects", () => {
    const aes = new AESWrapper();
    expect(Buffer.isBuffer(aes.aes256Key())).toBe(true);
    expect(Buffer.isBuffer(aes.aes256Seal(aes.aes256Key(), plaintext))).toBe(true);

    const keys = new X25519Wrapper().generateSecretAndPublicKey();
    expect(Buffer.isBuffer(keys.secretKey)).toBe(true);
    expect(Buffer.isBuffer(keys.publicKey)).toBe(true);
  });

  test("accepts a plain Uint8Array as well as a Buffer", () => {
    const aes = new AESWrapper();
    const key = new Uint8Array(aes.aes256Key());
    const sealed = aes.aes256Seal(key, plaintext);
    expect(aes.aes256Open(key, new Uint8Array(sealed))).toEqual(Buffer.from(plaintext));
  });

  test("a key wiped with fill(0) no longer decrypts", () => {
    const aes = new AESWrapper();
    const key = aes.aes256Key();
    const sealed = aes.aes256Seal(key, plaintext);
    key.fill(0);
    expect(key.every((byte) => byte === 0)).toBe(true);

    let caught: unknown;
    try {
      aes.aes256Open(key, sealed);
    } catch (err) {
      caught = err;
    }
    expect(isCasError(caught, CasErrorCode.DecryptionFailed)).toBe(true);
  });

  test("rejects a plain number array (the 2.x input type)", () => {
    const aes = new AESWrapper();
    const key = Array.from(aes.aes256Key());
    expect(() => aes.aes256Seal(key as unknown as Uint8Array, plaintext)).toThrow(/TypedArray/);
  });
});
