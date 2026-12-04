import { HpkeWrapper } from "../src-ts/hybrid/hpke";
import { CasErrorCode, isCasError } from "../src-ts/index";
import {test, expect} from '@playwright/test';

test.describe("Hybrid Encryption", () => {
    test("HPKE Encrypt and Decrypt", () => {
        const hpkeWrapper = new HpkeWrapper();
        const keyPair = hpkeWrapper.generateKeyPair();
        const encoder = new TextEncoder();
        const message = "This is a secret message";
        const messageBytes: Uint8Array = encoder.encode(message);
        const encrypted = hpkeWrapper.encrypt(messageBytes, keyPair.publicKey, keyPair.infoStr);
        const decrypted = hpkeWrapper.decrypt(
            encrypted.ciphertext,
            keyPair.secretKey,
            encrypted.encapsulatedKey,
            encrypted.tag,
            keyPair.infoStr
        );
        const decoder = new TextDecoder();
        const decryptedMessage = decoder.decode(new Uint8Array(decrypted));
        expect(decryptedMessage).toBe(message);
    });

    test("HPKE Encrypt and Decrypt with AAD", () => {
        const hpkeWrapper = new HpkeWrapper();
        const keyPair = hpkeWrapper.generateKeyPair();
        const encoder = new TextEncoder();
        const messageBytes: Uint8Array = encoder.encode("This is a secret message");
        const aad: Uint8Array = encoder.encode("message-id: 42");
        const encrypted = hpkeWrapper.encrypt(messageBytes, keyPair.publicKey, keyPair.infoStr, aad);
        const decrypt = (aadToUse?: Uint8Array) => hpkeWrapper.decrypt(
            encrypted.ciphertext,
            keyPair.secretKey,
            encrypted.encapsulatedKey,
            encrypted.tag,
            keyPair.infoStr,
            aadToUse
        );
        expect(decrypt(aad)).toEqual(messageBytes);
        expect(() => decrypt(encoder.encode("message-id: 43"))).toThrow();
        expect(() => decrypt()).toThrow();
    });

    test("HPKE Encrypt and Decrypt with a fixed application-specific info", () => {
        const hpkeWrapper = new HpkeWrapper();
        const keyPair = hpkeWrapper.generateKeyPair();
        const encoder = new TextEncoder();
        const messageBytes: Uint8Array = encoder.encode("This is a secret message");
        const info: Uint8Array = encoder.encode("my-app/v1/file-encryption");
        const encrypted = hpkeWrapper.encrypt(messageBytes, keyPair.publicKey, info);
        const decrypt = (infoToUse: Uint8Array) => hpkeWrapper.decrypt(
            encrypted.ciphertext,
            keyPair.secretKey,
            encrypted.encapsulatedKey,
            encrypted.tag,
            infoToUse
        );
        expect(decrypt(encoder.encode("my-app/v1/file-encryption"))).toEqual(messageBytes);
        expect(() => decrypt(encoder.encode("my-app/v1/messaging"))).toThrow();
    });

    test("HPKE Decrypt with AAD fails when encrypted without it", () => {
        const hpkeWrapper = new HpkeWrapper();
        const keyPair = hpkeWrapper.generateKeyPair();
        const messageBytes: Uint8Array = new TextEncoder().encode("This is a secret message");
        const encrypted = hpkeWrapper.encrypt(messageBytes, keyPair.publicKey, keyPair.infoStr);
        expect(() => hpkeWrapper.decrypt(
            encrypted.ciphertext,
            keyPair.secretKey,
            encrypted.encapsulatedKey,
            encrypted.tag,
            keyPair.infoStr,
            Uint8Array.of(1, 2, 3)
        )).toThrow();
    });

    test("HPKE info longer than 65,530 bytes throws CAS_INVALID_INPUT", () => {
        const hpkeWrapper = new HpkeWrapper();
        const keyPair = hpkeWrapper.generateKeyPair();
        const messageBytes: Uint8Array = new TextEncoder().encode("This is a secret message");
        const longestInfo: Uint8Array = Buffer.alloc(65_530, 0x61);
        const encrypted = hpkeWrapper.encrypt(messageBytes, keyPair.publicKey, longestInfo);
        const decrypt = (infoToUse: Uint8Array) => hpkeWrapper.decrypt(
            encrypted.ciphertext,
            keyPair.secretKey,
            encrypted.encapsulatedKey,
            encrypted.tag,
            infoToUse
        );
        expect(decrypt(longestInfo)).toEqual(messageBytes);

        const tooLongInfo: Uint8Array = Buffer.alloc(65_531, 0x61);
        const caught = (fn: () => unknown): unknown => {
            try {
                fn();
            } catch (err) {
                return err;
            }
            throw new Error("expected HPKE to throw");
        };
        expect(isCasError(caught(() => hpkeWrapper.encrypt(messageBytes, keyPair.publicKey, tooLongInfo)), CasErrorCode.InvalidInput)).toBe(true);
        expect(isCasError(caught(() => decrypt(tooLongInfo)), CasErrorCode.InvalidInput)).toBe(true);
    });
});