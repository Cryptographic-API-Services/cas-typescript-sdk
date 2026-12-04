import {
  CASSlhDsaKeyPairResult,
  slhDsaGenerateKeyPair,
  slhDsaSign,
  slhDsaVerify,
} from "../../index";



export class SlhDsaWrapper {

    /**
     * Generates an SLH-DSA (FIPS 205, SHAKE-128f parameter set) key pair.
     * The signing key is 64 bytes and the verification key is 32 bytes.
     * @returns CASSlhDsaKeyPairResult
     */

    public generateKeyPair(): CASSlhDsaKeyPairResult {
        return slhDsaGenerateKeyPair();
    }

    /**
     * Signs a message with an SLH-DSA signing key. Signatures are large (~17 KB)
     * and signing is noticeably slower than the other signature algorithms in this SDK.
     * @param message
     * @param signingKey
     * @returns Buffer
     */

    public sign(message: Uint8Array, signingKey: Uint8Array): Buffer {
        return slhDsaSign(message, signingKey);
    }

    /**
     * Verifies an SLH-DSA signature with a verification key.
     * @param message
     * @param signature
     * @param verificationKey
     * @returns boolean
     */

    public verify(message: Uint8Array, signature: Uint8Array, verificationKey: Uint8Array): boolean {
        return slhDsaVerify(message, signature, verificationKey);
    }
}
