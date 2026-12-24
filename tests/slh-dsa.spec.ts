import { expect, test } from "@playwright/test";
import { readFileSync } from "fs";
import { join } from "path";
import { SlhDsaWrapper } from "../src-ts/pqc/slh-dsa-wrapper";

test.describe("SLH-DSA Tests", () => {
  test("sign and verify", () => {
    const slhDsa = new SlhDsaWrapper();
    const keyPair = slhDsa.generateKeyPair();
    expect(keyPair.signingKey.length).toBe(64);
    expect(keyPair.verificationKey.length).toBe(32);

    const encoder = new TextEncoder();
    const message = encoder.encode("ThisIsMyMessageToSign");
    const signature = slhDsa.sign(message, keyPair.signingKey);
    const verified = slhDsa.verify(message, signature, keyPair.verificationKey);
    expect(verified).toBe(true);
  });

  test("verify fails for a tampered message", () => {
    const slhDsa = new SlhDsaWrapper();
    const keyPair = slhDsa.generateKeyPair();
    const encoder = new TextEncoder();
    const message = encoder.encode("ThisIsMyMessageToSign");
    const signature = slhDsa.sign(message, keyPair.signingKey);
    const tampered = encoder.encode("ThisIsMyMessageToSign2");
    const verified = slhDsa.verify(tampered, signature, keyPair.verificationKey);
    expect(verified).toBe(false);
  });

  test("verify fails with a different key pair's verification key", () => {
    const slhDsa = new SlhDsaWrapper();
    const signer = slhDsa.generateKeyPair();
    const other = slhDsa.generateKeyPair();
    const message = new TextEncoder().encode("ThisIsMyMessageToSign");
    const signature = slhDsa.sign(message, signer.signingKey);
    expect(slhDsa.verify(message, signature, other.verificationKey)).toBe(false);
  });

  test("verify fails for a tampered signature", () => {
    const slhDsa = new SlhDsaWrapper();
    const keyPair = slhDsa.generateKeyPair();
    const message = new TextEncoder().encode("ThisIsMyMessageToSign");
    const signature = slhDsa.sign(message, keyPair.signingKey);
    const tampered = Buffer.from(signature);
    tampered[tampered.length - 1] ^= 0xff;
    expect(slhDsa.verify(message, tampered, keyPair.verificationKey)).toBe(false);
  });

  test("wrong-length signature throws", () => {
    const slhDsa = new SlhDsaWrapper();
    const keyPair = slhDsa.generateKeyPair();
    const message = new TextEncoder().encode("ThisIsMyMessageToSign");
    expect(() => slhDsa.verify(message, Uint8Array.of(1, 2, 3), keyPair.verificationKey)).toThrow();
  });

  test("wrong-length keys throw", () => {
    const slhDsa = new SlhDsaWrapper();
    const keyPair = slhDsa.generateKeyPair();
    const encoder = new TextEncoder();
    const message = encoder.encode("ThisIsMyMessageToSign");
    expect(() => slhDsa.sign(message, Uint8Array.of(1, 2, 3))).toThrow();
    const signature = slhDsa.sign(message, keyPair.signingKey);
    expect(() => slhDsa.verify(message, signature, Uint8Array.of(1, 2, 3))).toThrow();
  });

  test("key pair and signature from release 3.0.1 still work", () => {
    const stored = JSON.parse(readFileSync(join(__dirname, "data", "slh-dsa", "release-3.0.1.json"), "utf8"));
    const message = Buffer.from(stored.message, "base64");
    const signingKey = Buffer.from(stored.signingKey, "base64");
    const verificationKey = Buffer.from(stored.verificationKey, "base64");
    const slhDsa = new SlhDsaWrapper();

    expect(slhDsa.verify(message, Buffer.from(stored.signature, "base64"), verificationKey)).toBe(true);
    expect(slhDsa.verify(message, slhDsa.sign(message, signingKey), verificationKey)).toBe(true);
  });
});
