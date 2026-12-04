import crypto from "node:crypto";
import {test, expect} from '@playwright/test';
import { HmacWrapper } from "../src-ts/message/index";

test.describe("HMAC Tests", () => {
  test("Sign and Verify", () => {
    const wrapper = new HmacWrapper();
    const key: string = "This is my array to hash";
    const encoder = new TextEncoder();
    const keyBytes: Uint8Array = encoder.encode(key);
    const message: string = "This is my message";
    const messageBytes = encoder.encode(message);
    const signature = wrapper.hmacSha2256SignBytes(keyBytes, messageBytes);
    const result = wrapper.hmacSha2256VerifyBytes(keyBytes, messageBytes, signature);
    expect(result).toBe(true);
  });
});

test.describe("HMAC empty message", () => {
  const key = new TextEncoder().encode("This is my HMAC key");
  const expected256 = Buffer.from(crypto.createHmac("sha256", Buffer.from(key)).update(Buffer.alloc(0)).digest());
  const expected512 = Buffer.from(crypto.createHmac("sha512", Buffer.from(key)).update(Buffer.alloc(0)).digest());

  test("signs and verifies an empty or null message", () => {
    const wrapper = new HmacWrapper();
    for (const message of [new Uint8Array(0), null, undefined]) {
      expect(wrapper.hmacSha2256SignBytes(key, message)).toEqual(expected256);
      expect(wrapper.hmacSha2512SignBytes(key, message)).toEqual(expected512);
      expect(wrapper.hmacSha2256VerifyBytes(key, message, expected256)).toBe(true);
      expect(wrapper.hmacSha2512VerifyBytes(key, message, expected512)).toBe(true);
    }
    expect(wrapper.hmacSha2256VerifyBytes(key, Uint8Array.of(0x61), expected256)).toBe(false);
  });
});

test.describe("HMAC-SHA384 and HMAC-SHA3 match node:crypto", () => {
  const key = new TextEncoder().encode("This is my HMAC key");
  const wrapper = new HmacWrapper();
  const cases = [
    { algorithm: "sha384", length: 48, sign: wrapper.hmacSha2384SignBytes.bind(wrapper), verify: wrapper.hmacSha2384VerifyBytes.bind(wrapper) },
    { algorithm: "sha3-256", length: 32, sign: wrapper.hmacSha3256SignBytes.bind(wrapper), verify: wrapper.hmacSha3256VerifyBytes.bind(wrapper) },
    { algorithm: "sha3-384", length: 48, sign: wrapper.hmacSha3384SignBytes.bind(wrapper), verify: wrapper.hmacSha3384VerifyBytes.bind(wrapper) },
    { algorithm: "sha3-512", length: 64, sign: wrapper.hmacSha3512SignBytes.bind(wrapper), verify: wrapper.hmacSha3512VerifyBytes.bind(wrapper) },
  ];

  for (const mac of cases) {
    test(`HMAC-${mac.algorithm}`, () => {
      const message = new TextEncoder().encode("This is my message");
      const expected = Buffer.from(crypto.createHmac(mac.algorithm, Buffer.from(key)).update(Buffer.from(message)).digest());
      const expectedEmpty = Buffer.from(crypto.createHmac(mac.algorithm, Buffer.from(key)).update(Buffer.alloc(0)).digest());
      expect(expected.length).toBe(mac.length);

      expect(mac.sign(key, message)).toEqual(expected);
      expect(mac.verify(key, message, expected)).toBe(true);
      expect(mac.verify(key, Uint8Array.of(0x61), expected)).toBe(false);
      expect(mac.verify(key, message, expected.slice(0, mac.length - 1))).toBe(false);
      for (const empty of [new Uint8Array(0), null, undefined]) {
        expect(mac.sign(key, empty)).toEqual(expectedEmpty);
        expect(mac.verify(key, empty, expectedEmpty)).toBe(true);
      }
      expect(() => mac.sign(new Uint8Array(0), message)).toThrow("Must provide an allocated key");
      expect(() => mac.verify(key, message, new Uint8Array(0))).toThrow("Must provide an allocated signature");
    });
  }
});

test.describe("Deprecated HMAC-SHA2 method names", () => {
  test("forward to the hmacSha2256 / hmacSha2512 methods", () => {
    const wrapper = new HmacWrapper();
    const key = new TextEncoder().encode("This is my HMAC key");
    const message = new TextEncoder().encode("This is my message");
    const tag256 = wrapper.hmacSha2256SignBytes(key, message);
    const tag512 = wrapper.hmacSha2512SignBytes(key, message);
    expect(wrapper.hmacSignBytes(key, message)).toEqual(tag256);
    expect(wrapper.hmacVerifyBytes(key, message, tag256)).toBe(true);
    expect(wrapper.hmacSha512SignBytes(key, message)).toEqual(tag512);
    expect(wrapper.hmacSha512VerifyBytes(key, message, tag512)).toBe(true);
    expect(() => wrapper.hmacSignBytes(new Uint8Array(0), message)).toThrow("Must provide an allocated key");
    expect(() => wrapper.hmacSha512VerifyBytes(key, message, new Uint8Array(0))).toThrow("Must provide an allocated signature");
  });
});
