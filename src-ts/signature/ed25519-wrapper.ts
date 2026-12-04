import {
  CASED25519KeyPairResult,
  generateEd25519Keys,
  signEd25519,
  verifyEd25519,
  verifyEd25519WithKeyPair,
} from "../../index";


export class Ed25519Wrapper {
  /**
   * Generates a new Ed25519 key pair
   */
  
  public getKeyPair(): CASED25519KeyPairResult {
    return generateEd25519Keys();
  }

  /**
   * Signs a message with the given Ed25519 private key
   * @param privateKey The private key to sign the message with
   * @param message The message to sign
   * @returns The signature
   */
  
  public signBytes(privateKey: Uint8Array, message: Uint8Array): Buffer {
    return signEd25519(privateKey, message);
  }

  /**
   * Verifies a signature for a message with the given Ed25519 public key
   * @param publicKey The public key to verify the signature with
   * @param message The signed message
   * @param signature The signature to verify
   * @returns True if the signature is valid, false otherwise
   */
  
  public verifyBytes(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
    return verifyEd25519(publicKey, message, signature);
  }

  /**
   * Verifies a signature for a message with the given Ed25519 key pair (the 32 byte private key).
   * Uses strict verification, like verifyBytes, so malleable signatures are rejected.
   * @param keyPair The 32 byte private key to verify the signature with
   * @param message The signed message
   * @param signature The signature to verify
   * @returns True if the signature is valid, false otherwise
   */

  public verifyWithKeyPairBytes(keyPair: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
    return verifyEd25519WithKeyPair(keyPair, message, signature);
  }
}
