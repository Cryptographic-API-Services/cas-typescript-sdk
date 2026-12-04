import { cmacAes128Sign, cmacAes128Verify, cmacAes256Sign, cmacAes256Verify } from "../../index";

/**
 * AES-CMAC (NIST SP 800-38B, RFC 4493). The tag is always the full 16-byte AES block:
 * truncated tags are neither produced nor accepted. A key of the wrong length throws an
 * `Error` whose `code` is `CasErrorCode.InvalidKey`.
 */
export class CmacWrapper {
    /**
     * Signs a message with AES-128-CMAC.
     * @param key The 16-byte AES-128 key
     * @param message The message to authenticate
     * @returns The 16-byte CMAC tag
     */
    public cmacAes128SignBytes(key: Uint8Array, message: Uint8Array | null | undefined): Buffer {
        return cmacAes128Sign(key, message ?? new Uint8Array(0));
    }

    /**
     * Verifies an AES-128-CMAC tag in constant time.
     * @param key The 16-byte AES-128 key
     * @param message The message that was authenticated
     * @param tag The 16-byte tag to verify
     * @returns True if the tag is valid for the key and message; false for any other tag, including one of the wrong length
     */
    public cmacAes128VerifyBytes(key: Uint8Array, message: Uint8Array | null | undefined, tag: Uint8Array): boolean {
        return cmacAes128Verify(key, message ?? new Uint8Array(0), tag);
    }

    /**
     * Signs a message with AES-256-CMAC.
     * @param key The 32-byte AES-256 key
     * @param message The message to authenticate
     * @returns The 16-byte CMAC tag
     */
    public cmacAes256SignBytes(key: Uint8Array, message: Uint8Array | null | undefined): Buffer {
        return cmacAes256Sign(key, message ?? new Uint8Array(0));
    }

    /**
     * Verifies an AES-256-CMAC tag in constant time.
     * @param key The 32-byte AES-256 key
     * @param message The message that was authenticated
     * @param tag The 16-byte tag to verify
     * @returns True if the tag is valid for the key and message; false for any other tag, including one of the wrong length
     */
    public cmacAes256VerifyBytes(key: Uint8Array, message: Uint8Array | null | undefined, tag: Uint8Array): boolean {
        return cmacAes256Verify(key, message ?? new Uint8Array(0), tag);
    }
}
