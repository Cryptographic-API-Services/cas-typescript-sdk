import { expect, test } from "@playwright/test";
import { CasErrorCode, CmacWrapper, isCasError } from "../src-ts/index";

const hex = (value: string): Uint8Array => Buffer.from(value, "hex");

function expectInvalidKey(fn: () => unknown): void {
  let caught: unknown;
  try {
    fn();
  } catch (err) {
    caught = err;
  }
  expect(isCasError(caught, CasErrorCode.InvalidKey)).toBe(true);
}

// NIST SP 800-38B Appendix D: Example 1 (empty message) and Example 2 for each key size.
const cases = [
  {
    name: "AES-128-CMAC",
    key: hex("2b7e151628aed2a6abf7158809cf4f3c"),
    emptyTag: hex("bb1d6929e95937287fa37d129b756746"),
    blockTag: hex("070a16b46b4d4144f79bdd9dd04a287c"),
    wrongKeys: [new Uint8Array(0), Buffer.alloc(15, 0), Buffer.alloc(24, 0), Buffer.alloc(32, 0)],
    sign: (c: CmacWrapper) => c.cmacAes128SignBytes.bind(c),
    verify: (c: CmacWrapper) => c.cmacAes128VerifyBytes.bind(c),
  },
  {
    name: "AES-256-CMAC",
    key: hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"),
    emptyTag: hex("028962f61b7bf89efc6b551f4667d983"),
    blockTag: hex("28a7023f452e8f82bd4bf28d8c37c35c"),
    wrongKeys: [new Uint8Array(0), Buffer.alloc(16, 0), Buffer.alloc(24, 0), Buffer.alloc(33, 0)],
    sign: (c: CmacWrapper) => c.cmacAes256SignBytes.bind(c),
    verify: (c: CmacWrapper) => c.cmacAes256VerifyBytes.bind(c),
  },
];
const block = hex("6bc1bee22e409f96e93d7e117393172a");

for (const mac of cases) {
  test.describe(mac.name, () => {
    const wrapper = new CmacWrapper();
    const sign = mac.sign(wrapper);
    const verify = mac.verify(wrapper);

    test("matches the SP 800-38B examples and verifies them", () => {
      expect(sign(mac.key, block)).toEqual(mac.blockTag);
      expect(verify(mac.key, block, mac.blockTag)).toBe(true);
    });

    test("signs and verifies an empty or null message", () => {
      for (const message of [new Uint8Array(0), null, undefined]) {
        expect(sign(mac.key, message)).toEqual(mac.emptyTag);
        expect(verify(mac.key, message, mac.emptyTag)).toBe(true);
      }
    });

    test("rejects a tampered message, a tampered tag and a truncated tag", () => {
      const tampered = Buffer.from(mac.blockTag);
      tampered[0] ^= 1;
      expect(verify(mac.key, Buffer.concat([block, Uint8Array.of(0)]), mac.blockTag)).toBe(false);
      expect(verify(mac.key, block, tampered)).toBe(false);
      expect(verify(mac.key, block, mac.blockTag.slice(0, 8))).toBe(false);
      expect(verify(mac.key, block, new Uint8Array(0))).toBe(false);
    });

    test("throws CAS_INVALID_KEY for a key of the wrong length", () => {
      for (const key of mac.wrongKeys) {
        expectInvalidKey(() => sign(key, block));
        expectInvalidKey(() => verify(key, block, mac.blockTag));
      }
    });
  });
}
