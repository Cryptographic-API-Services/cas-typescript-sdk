import {
    hmacSha2256Sign,
    hmacSha2256Verify,
    hmacSha2384Sign,
    hmacSha2384Verify,
    hmacSha2512Sign,
    hmacSha2512Verify,
    hmacSha3256Sign,
    hmacSha3256Verify,
    hmacSha3384Sign,
    hmacSha3384Verify,
    hmacSha3512Sign,
    hmacSha3512Verify,
} from "../../index";

/**
 * HMAC (RFC 2104) over SHA-2 and SHA-3. Method names carry the hash family and size:
 * `hmacSha2256*` is HMAC-SHA2-256, `hmacSha3256*` is HMAC-SHA3-256. Every method throws a
 * plain `Error` for an empty key, and the verify methods also for an empty tag.
 */
export class HmacWrapper {
    /**
     * Signs a message with HMAC-SHA2-256.
     * @param key The HMAC key
     * @param message The message to authenticate
     * @returns The 32-byte HMAC-SHA2-256 tag
     */
    public hmacSha2256SignBytes(key: Uint8Array, message: Uint8Array | null | undefined): Buffer {
        if (key?.length === 0) {
            throw new Error("Must provide an allocated key");
        }
        return hmacSha2256Sign(key, message ?? new Uint8Array(0));
    }

    /**
     * Verifies an HMAC-SHA2-256 tag in constant time.
     * @param key The HMAC key
     * @param message The message that was authenticated
     * @param signature The 32-byte tag to verify
     * @returns True if the tag is valid for the key and message
     */
    public hmacSha2256VerifyBytes(key: Uint8Array, message: Uint8Array | null | undefined, signature: Uint8Array): boolean {
        if (key?.length === 0) {
            throw new Error("Must provide an allocated key");
        }
        if (signature?.length === 0) {
            throw new Error("Must provide an allocated signature");
        }
        return hmacSha2256Verify(key, message ?? new Uint8Array(0), signature);
    }

    /**
     * Signs a message with HMAC-SHA2-384.
     * @param key The HMAC key
     * @param message The message to authenticate
     * @returns The 48-byte HMAC-SHA2-384 tag
     */
    public hmacSha2384SignBytes(key: Uint8Array, message: Uint8Array | null | undefined): Buffer {
        if (key?.length === 0) {
            throw new Error("Must provide an allocated key");
        }
        return hmacSha2384Sign(key, message ?? new Uint8Array(0));
    }

    /**
     * Verifies an HMAC-SHA2-384 tag in constant time.
     * @param key The HMAC key
     * @param message The message that was authenticated
     * @param signature The 48-byte tag to verify
     * @returns True if the tag is valid for the key and message
     */
    public hmacSha2384VerifyBytes(key: Uint8Array, message: Uint8Array | null | undefined, signature: Uint8Array): boolean {
        if (key?.length === 0) {
            throw new Error("Must provide an allocated key");
        }
        if (signature?.length === 0) {
            throw new Error("Must provide an allocated signature");
        }
        return hmacSha2384Verify(key, message ?? new Uint8Array(0), signature);
    }

    /**
     * Signs a message with HMAC-SHA2-512.
     * @param key The HMAC key
     * @param message The message to authenticate
     * @returns The 64-byte HMAC-SHA2-512 tag
     */
    public hmacSha2512SignBytes(key: Uint8Array, message: Uint8Array | null | undefined): Buffer {
        if (key?.length === 0) {
            throw new Error("Must provide an allocated key");
        }
        return hmacSha2512Sign(key, message ?? new Uint8Array(0));
    }

    /**
     * Verifies an HMAC-SHA2-512 tag in constant time.
     * @param key The HMAC key
     * @param message The message that was authenticated
     * @param signature The 64-byte tag to verify
     * @returns True if the tag is valid for the key and message
     */
    public hmacSha2512VerifyBytes(key: Uint8Array, message: Uint8Array | null | undefined, signature: Uint8Array): boolean {
        if (key?.length === 0) {
            throw new Error("Must provide an allocated key");
        }
        if (signature?.length === 0) {
            throw new Error("Must provide an allocated signature");
        }
        return hmacSha2512Verify(key, message ?? new Uint8Array(0), signature);
    }

    /**
     * Signs a message with HMAC-SHA3-256.
     * @param key The HMAC key
     * @param message The message to authenticate
     * @returns The 32-byte HMAC-SHA3-256 tag
     */
    public hmacSha3256SignBytes(key: Uint8Array, message: Uint8Array | null | undefined): Buffer {
        if (key?.length === 0) {
            throw new Error("Must provide an allocated key");
        }
        return hmacSha3256Sign(key, message ?? new Uint8Array(0));
    }

    /**
     * Verifies an HMAC-SHA3-256 tag in constant time.
     * @param key The HMAC key
     * @param message The message that was authenticated
     * @param signature The 32-byte tag to verify
     * @returns True if the tag is valid for the key and message
     */
    public hmacSha3256VerifyBytes(key: Uint8Array, message: Uint8Array | null | undefined, signature: Uint8Array): boolean {
        if (key?.length === 0) {
            throw new Error("Must provide an allocated key");
        }
        if (signature?.length === 0) {
            throw new Error("Must provide an allocated signature");
        }
        return hmacSha3256Verify(key, message ?? new Uint8Array(0), signature);
    }

    /**
     * Signs a message with HMAC-SHA3-384.
     * @param key The HMAC key
     * @param message The message to authenticate
     * @returns The 48-byte HMAC-SHA3-384 tag
     */
    public hmacSha3384SignBytes(key: Uint8Array, message: Uint8Array | null | undefined): Buffer {
        if (key?.length === 0) {
            throw new Error("Must provide an allocated key");
        }
        return hmacSha3384Sign(key, message ?? new Uint8Array(0));
    }

    /**
     * Verifies an HMAC-SHA3-384 tag in constant time.
     * @param key The HMAC key
     * @param message The message that was authenticated
     * @param signature The 48-byte tag to verify
     * @returns True if the tag is valid for the key and message
     */
    public hmacSha3384VerifyBytes(key: Uint8Array, message: Uint8Array | null | undefined, signature: Uint8Array): boolean {
        if (key?.length === 0) {
            throw new Error("Must provide an allocated key");
        }
        if (signature?.length === 0) {
            throw new Error("Must provide an allocated signature");
        }
        return hmacSha3384Verify(key, message ?? new Uint8Array(0), signature);
    }

    /**
     * Signs a message with HMAC-SHA3-512.
     * @param key The HMAC key
     * @param message The message to authenticate
     * @returns The 64-byte HMAC-SHA3-512 tag
     */
    public hmacSha3512SignBytes(key: Uint8Array, message: Uint8Array | null | undefined): Buffer {
        if (key?.length === 0) {
            throw new Error("Must provide an allocated key");
        }
        return hmacSha3512Sign(key, message ?? new Uint8Array(0));
    }

    /**
     * Verifies an HMAC-SHA3-512 tag in constant time.
     * @param key The HMAC key
     * @param message The message that was authenticated
     * @param signature The 64-byte tag to verify
     * @returns True if the tag is valid for the key and message
     */
    public hmacSha3512VerifyBytes(key: Uint8Array, message: Uint8Array | null | undefined, signature: Uint8Array): boolean {
        if (key?.length === 0) {
            throw new Error("Must provide an allocated key");
        }
        if (signature?.length === 0) {
            throw new Error("Must provide an allocated signature");
        }
        return hmacSha3512Verify(key, message ?? new Uint8Array(0), signature);
    }

    /**
     * HMAC-SHA2-256, under its previous name.
     * @deprecated Use {@link HmacWrapper.hmacSha2256SignBytes}, which says that the hash is SHA-2.
     */
    public hmacSignBytes(key: Uint8Array, message: Uint8Array | null | undefined): Buffer {
        return this.hmacSha2256SignBytes(key, message);
    }

    /**
     * HMAC-SHA2-256, under its previous name.
     * @deprecated Use {@link HmacWrapper.hmacSha2256VerifyBytes}, which says that the hash is SHA-2.
     */
    public hmacVerifyBytes(key: Uint8Array, message: Uint8Array | null | undefined, signature: Uint8Array): boolean {
        return this.hmacSha2256VerifyBytes(key, message, signature);
    }

    /**
     * HMAC-SHA2-512, under its previous name.
     * @deprecated Use {@link HmacWrapper.hmacSha2512SignBytes}, which says that the hash is SHA-2.
     */
    public hmacSha512SignBytes(key: Uint8Array, message: Uint8Array | null | undefined): Buffer {
        return this.hmacSha2512SignBytes(key, message);
    }

    /**
     * HMAC-SHA2-512, under its previous name.
     * @deprecated Use {@link HmacWrapper.hmacSha2512VerifyBytes}, which says that the hash is SHA-2.
     */
    public hmacSha512VerifyBytes(key: Uint8Array, message: Uint8Array | null | undefined, signature: Uint8Array): boolean {
        return this.hmacSha2512VerifyBytes(key, message, signature);
    }
}
