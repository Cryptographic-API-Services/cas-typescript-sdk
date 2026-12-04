import { test, expect } from '@playwright/test';
import * as crypto from 'crypto';
import { RSAWrapper, CASRSAKeyPairResult } from '../src-ts/asymmetric/index';

test('RSA Verify', async () => {
      const rsaWrapper = new RSAWrapper();
      const keys: CASRSAKeyPairResult = rsaWrapper.getKeyPair(2048);
      const message: string = "This is my message";
      const encoder = new TextEncoder();
      const toSignBytes: Uint8Array = encoder.encode(message);
      const signature: Uint8Array = rsaWrapper.sign(keys.privateKey, toSignBytes);
      const verified = rsaWrapper.verify(keys.publicKey, toSignBytes, signature);
      expect(verified).toBe(true);
});

test('RSA 3072 bit keys sign and verify', async () => {
      const rsaWrapper = new RSAWrapper();
      const keys: CASRSAKeyPairResult = rsaWrapper.getKeyPair(3072);
      const toSignBytes: Uint8Array = new TextEncoder().encode("This is my message");
      const signature: Uint8Array = rsaWrapper.sign(keys.privateKey, toSignBytes);
      expect(rsaWrapper.verify(keys.publicKey, toSignBytes, signature)).toBe(true);
});

test('RSA rejects key sizes under 2048 bits', async () => {
      const rsaWrapper = new RSAWrapper();
      expect(() => rsaWrapper.getKeyPair(1024)).toThrow(/2048, 3072 or 4096/);
});

test('RSA signs messages longer than the modulus', async () => {
      const rsaWrapper = new RSAWrapper();
      const keys = rsaWrapper.getKeyPair(2048);
      const message: Uint8Array = Buffer.from(crypto.randomBytes(10_000));
      const signature = rsaWrapper.sign(keys.privateKey, message);
      expect(signature.length).toBe(256);
      expect(rsaWrapper.verify(keys.publicKey, message, signature)).toBe(true);
      message[0] ^= 1;
      expect(rsaWrapper.verify(keys.publicKey, message, signature)).toBe(false);
});

test('RSA signature from Node crypto RS256 verifies with RSAWrapper', async () => {
      const rsaWrapper = new RSAWrapper();
      const keys = rsaWrapper.getKeyPair(2048);
      const message = Buffer.from("Signed by Node, verified by cas-typescript-sdk");
      const nodeSignature = crypto.sign('sha256', message, keys.privateKey);
      expect(rsaWrapper.verify(keys.publicKey, Buffer.from(message), Buffer.from(nodeSignature))).toBe(true);
});

test('RSA signature from RSAWrapper verifies with Node crypto RS256', async () => {
      const rsaWrapper = new RSAWrapper();
      const keys = rsaWrapper.getKeyPair(2048);
      const message = Buffer.from("Signed by cas-typescript-sdk, verified by Node");
      const signature = Buffer.from(rsaWrapper.sign(keys.privateKey, Buffer.from(message)));
      expect(crypto.verify('sha256', message, keys.publicKey, signature)).toBe(true);
      expect(crypto.verify('sha256', Buffer.from("something else"), keys.publicKey, signature)).toBe(false);
});

test('RSA signatures from Node keys verify, and RS256 is deterministic', async () => {
      const rsaWrapper = new RSAWrapper();
      const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', {
            modulusLength: 2048,
            privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
            publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
      });
      const message = Buffer.from("Node-generated key pair");
      const signature = rsaWrapper.sign(privateKey, message);
      expect(Buffer.from(signature).equals(crypto.sign('sha256', Buffer.from(message), privateKey))).toBe(true);
      expect(rsaWrapper.verify(publicKey, message, signature)).toBe(true);
});

test('RSA 1.x-style signatures (PKCS#1 v1.5 without DigestInfo) no longer verify', async () => {
      const rsaWrapper = new RSAWrapper();
      const keys = rsaWrapper.getKeyPair(2048);
      const message = Buffer.from("old format");
      const digest = crypto.createHash('sha256').update(message).digest();
      const legacySignature = crypto.privateEncrypt(
            { key: keys.privateKey, padding: crypto.constants.RSA_PKCS1_PADDING },
            digest,
      );
      expect(rsaWrapper.verify(keys.publicKey, Buffer.from(message), Buffer.from(legacySignature))).toBe(false);
      expect(rsaWrapper.verify(keys.publicKey, Buffer.from(digest), Buffer.from(legacySignature))).toBe(false);
});

const pssOptions = { padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 };

test('RSA PSS sign and verify round trip, with randomized signatures', async () => {
      const rsaWrapper = new RSAWrapper();
      const keys = rsaWrapper.getKeyPair(2048);
      const message = new TextEncoder().encode("This is my message");
      const signature = rsaWrapper.signPss(keys.privateKey, message);
      expect(signature.length).toBe(256);
      expect(rsaWrapper.verifyPss(keys.publicKey, message, signature)).toBe(true);
      const secondSignature = rsaWrapper.signPss(keys.privateKey, message);
      expect(Buffer.from(secondSignature).equals(Buffer.from(signature))).toBe(false);
      expect(rsaWrapper.verifyPss(keys.publicKey, message, secondSignature)).toBe(true);
});

test('RSA PSS rejects a tampered message or signature', async () => {
      const rsaWrapper = new RSAWrapper();
      const keys = rsaWrapper.getKeyPair(2048);
      const message: Uint8Array = Buffer.from(crypto.randomBytes(10_000));
      const signature = rsaWrapper.signPss(keys.privateKey, message);
      const tamperedMessage = Buffer.from(message);
      tamperedMessage[0] ^= 1;
      expect(rsaWrapper.verifyPss(keys.publicKey, tamperedMessage, signature)).toBe(false);
      const tamperedSignature = Buffer.from(signature);
      tamperedSignature[signature.length - 1] ^= 1;
      expect(rsaWrapper.verifyPss(keys.publicKey, message, tamperedSignature)).toBe(false);
});

test('RSA PSS rejects a signature checked against the wrong key', async () => {
      const rsaWrapper = new RSAWrapper();
      const keys = rsaWrapper.getKeyPair(2048);
      const otherKeys = rsaWrapper.getKeyPair(2048);
      const message = Buffer.from("wrong key");
      const signature = rsaWrapper.signPss(keys.privateKey, message);
      expect(rsaWrapper.verifyPss(otherKeys.publicKey, message, signature)).toBe(false);
});

test('RSA PSS and RS256 signatures are not interchangeable', async () => {
      const rsaWrapper = new RSAWrapper();
      const keys = rsaWrapper.getKeyPair(2048);
      const message = Buffer.from("pss vs pkcs1v15");
      expect(rsaWrapper.verify(keys.publicKey, message, rsaWrapper.signPss(keys.privateKey, message))).toBe(false);
      expect(rsaWrapper.verifyPss(keys.publicKey, message, rsaWrapper.sign(keys.privateKey, message))).toBe(false);
});

test('RSA PSS validates its inputs', async () => {
      const rsaWrapper = new RSAWrapper();
      const keys = rsaWrapper.getKeyPair(2048);
      const message = Buffer.from("inputs");
      expect(() => rsaWrapper.signPss("", message)).toThrow(/private key/);
      expect(() => rsaWrapper.signPss(keys.privateKey, new Uint8Array(0))).toThrow(/message/);
      expect(() => rsaWrapper.verifyPss("", message, Uint8Array.of(1))).toThrow(/public key/);
      expect(() => rsaWrapper.verifyPss(keys.publicKey, new Uint8Array(0), Uint8Array.of(1))).toThrow(/message/);
      expect(() => rsaWrapper.verifyPss(keys.publicKey, message, new Uint8Array(0))).toThrow(/signature/);
});

test('RSA PSS signature from Node crypto verifies with RSAWrapper', async () => {
      const rsaWrapper = new RSAWrapper();
      const keys = rsaWrapper.getKeyPair(2048);
      const message = Buffer.from("Signed by Node, verified by cas-typescript-sdk");
      const nodeSignature = crypto.sign('sha256', message, { key: keys.privateKey, ...pssOptions });
      expect(rsaWrapper.verifyPss(keys.publicKey, Buffer.from(message), Buffer.from(nodeSignature))).toBe(true);
      const otherSaltLength = crypto.sign('sha256', message, { key: keys.privateKey, ...pssOptions, saltLength: 20 });
      expect(rsaWrapper.verifyPss(keys.publicKey, Buffer.from(message), Buffer.from(otherSaltLength))).toBe(false);
});

test('RSA PSS signature from RSAWrapper verifies with Node crypto', async () => {
      const rsaWrapper = new RSAWrapper();
      const keys = rsaWrapper.getKeyPair(2048);
      const message = Buffer.from("Signed by cas-typescript-sdk, verified by Node");
      const signature = Buffer.from(rsaWrapper.signPss(keys.privateKey, Buffer.from(message)));
      expect(crypto.verify('sha256', message, { key: keys.publicKey, ...pssOptions }, signature)).toBe(true);
      expect(crypto.verify('sha256', Buffer.from("something else"), { key: keys.publicKey, ...pssOptions }, signature)).toBe(false);
});
