import { expect, test } from "@playwright/test";
import * as sdk from "../src-ts/index";

// Guards the barrel exports for the APIs added with cas-lib 0.2.85 (issue #90),
// so a wrapper cannot be implemented but left out of the published package.
test.describe("Public API exports", () => {
  test("cas-lib 0.2.85 wrappers are exported from the package root", () => {
    expect(typeof sdk.AESGCMSIVWrapper).toBe("function");
    expect(typeof sdk.MlKem1024Wrapper).toBe("function");
    expect(typeof sdk.MlDsa65Wrapper).toBe("function");
    expect(typeof sdk.SlhDsaWrapper).toBe("function");
    expect(typeof sdk.Pbkdf2Wrapper).toBe("function");
  });

  test("new methods on existing wrappers are present", () => {
    expect(typeof new sdk.AESWrapper().aes128KeyFromBytes).toBe("function");
    expect(typeof new sdk.AESWrapper().aes256KeyFromBytes).toBe("function");
    expect(typeof new sdk.Ed25519Wrapper().verifyWithKeyPairBytes).toBe("function");
    expect(typeof new sdk.Argon2Wrapper().deriveAes128Key).toBe("function");
    expect(typeof new sdk.Argon2Wrapper().deriveAes256Key).toBe("function");
  });

  test("cas-lib 0.2.91 SHA-2 / HMAC-SHA512 wrappers are exported", () => {
    expect(typeof sdk.SHA2Wrapper).toBe("function");
    expect(sdk.HasherType.SHA2).toBe(3);
    expect(typeof new sdk.HmacWrapper().hmacSha512SignBytes).toBe("function");
    expect(typeof new sdk.HmacWrapper().hmacSha512VerifyBytes).toBe("function");
  });

  test("cas-lib 0.6.0 re-derivable Argon2 AES key methods are present", () => {
    expect(typeof new sdk.Argon2Wrapper().generateSalt).toBe("function");
    expect(typeof new sdk.Argon2Wrapper().deriveAes128KeyWithSalt).toBe("function");
    expect(typeof new sdk.Argon2Wrapper().deriveAes256KeyWithSalt).toBe("function");
  });

  test("AES key wrapping wrapper is exported", () => {
    expect(typeof sdk.AesKeyWrapWrapper).toBe("function");
  });

  test("cas-lib 0.7.3 CMAC wrapper and HMAC-SHA2 / SHA3 methods are exported", () => {
    const cmac = new sdk.CmacWrapper();
    for (const method of ["cmacAes128SignBytes", "cmacAes128VerifyBytes", "cmacAes256SignBytes", "cmacAes256VerifyBytes"] as const) {
      expect(typeof cmac[method]).toBe("function");
    }
    const hmac = new sdk.HmacWrapper();
    for (const method of [
      "hmacSha2256SignBytes",
      "hmacSha2256VerifyBytes",
      "hmacSha2384SignBytes",
      "hmacSha2384VerifyBytes",
      "hmacSha2512SignBytes",
      "hmacSha2512VerifyBytes",
      "hmacSha3256SignBytes",
      "hmacSha3256VerifyBytes",
      "hmacSha3384SignBytes",
      "hmacSha3384VerifyBytes",
      "hmacSha3512SignBytes",
      "hmacSha3512VerifyBytes",
    ] as const) {
      expect(typeof hmac[method]).toBe("function");
    }
  });

  test("HKDF wrapper is exported", () => {
    expect(typeof sdk.HkdfWrapper).toBe("function");
    const hkdf = new sdk.HkdfWrapper();
    for (const hash of ["Sha256", "Sha512"]) {
      for (const step of ["Extract", "Expand", "Derive"]) {
        expect(typeof (hkdf as unknown as Record<string, unknown>)[`hkdf${hash}${step}`]).toBe("function");
      }
    }
  });
});
