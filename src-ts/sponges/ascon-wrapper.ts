import {
  ascon128Decrypt,
  ascon128DecryptWithAad,
  ascon128Encrypt,
  ascon128EncryptWithAad,
  ascon128KeyGenerate,
  ascon128NonceGenerate,
  ascon128Open,
  ascon128Seal,
} from "../../index";


export class AsconWrapper {
  /**
   * Encrypts with Ascon-AEAD128 under a fresh random 128 bit nonce and returns
   * `nonce (16 bytes) || ciphertext || tag (16 bytes)`. This is the recommended API: the
   * nonce is generated for you, so it cannot be reused by mistake. The 128 bit nonce leaves a
   * far larger margin than the 96 bit nonces of AES-GCM and ChaCha20-Poly1305.
   * @param key 16 byte key from ascon128Key()
   * @param plaintext
   * @param aad optional additional authenticated data: not encrypted or stored in the
   * output, but the same bytes must be passed to ascon128Open. Omitting it is the same as empty AAD.
   * @returns Buffer
   */

  ascon128Seal(key: Uint8Array, plaintext: Uint8Array, aad?: Uint8Array): Buffer {
    return ascon128Seal(key, plaintext, aad);
  }

  /**
   * Decrypts a `nonce || ciphertext || tag` blob produced by ascon128Seal.
   * Throws CAS_INVALID_KEY for a key of the wrong length, CAS_INVALID_INPUT for a blob
   * shorter than nonce + tag (32 bytes), and CAS_DECRYPTION_FAILED if the key, ciphertext,
   * tag or AAD do not authenticate.
   * @param key the key passed to ascon128Seal
   * @param sealed output of ascon128Seal
   * @param aad the AAD passed to ascon128Seal, if any
   * @returns Buffer
   */

  ascon128Open(key: Uint8Array, sealed: Uint8Array, aad?: Uint8Array): Buffer {
    return ascon128Open(key, sealed, aad);
  }

  /**
   * Generates an Ascon 128 key
   * @returns Buffer
   */
  
  ascon128Key(): Buffer {
    return ascon128KeyGenerate();
  }

  /**
   * Generates and Ascon 128 nonce.
   * @returns Buffer
   */
  
  ascon128Nonce(): Buffer {
    return ascon128NonceGenerate();
  }

  /**
   * Encrypts with Ascon 128 using the key and nonce generated from ascon128Key() and ascon128Nonce() respectively.
   * Never reuse a nonce with the same key. Prefer ascon128Seal, which generates the nonce for you.
   * @param key 
   * @param nonce 
   * @param plaintext 
   * @returns 
   */
  
  ascon128Encrypt(
    key: Uint8Array,
    nonce: Uint8Array,
    plaintext: Uint8Array,
  ): Buffer {
    if (!key || key.length === 0) {
      throw new Error("Key is required");
    }
    if (!nonce || nonce.length === 0) {
      throw new Error("Nonce is required");
    }
    if (!plaintext || plaintext.length === 0) {
      throw new Error("Plaintext is required");
    }
    return ascon128Encrypt(key, nonce, plaintext);
  }

   /**
   * Decrypts with Ascon 128 using the key and nonce generated from ascon128Key() and ascon128Nonce() respectively.
   * @param key 
   * @param nonce 
   * @param ciphertext 
   * @returns Buffer
   */
  
  ascon128Decrypt(
    key: Uint8Array,
    nonce: Uint8Array,
    ciphertext: Uint8Array,
  ): Buffer {
    if (!key || key.length === 0) {
      throw new Error("Key is required");
    }
    if (!nonce || nonce.length === 0) {
      throw new Error("Nonce is required");
    }
    if (!ciphertext || ciphertext.length === 0) {
      throw new Error("Ciphertext is required");
    }
    return ascon128Decrypt(key, nonce, ciphertext);
  }

  /**
   * Encrypts with Ascon-AEAD128 under a caller-supplied 128 bit nonce and binds `aad`, returning
   * `ciphertext || tag (16 bytes)`. The AAD is not encrypted or stored in the output, but
   * ascon128DecryptWithAad only succeeds with the same bytes. Never reuse a nonce with the same
   * key: that breaks Ascon-AEAD128's confidentiality guarantee. Prefer ascon128Seal, which
   * generates the nonce for you and also takes AAD.
   * Empty AAD gives the same output as ascon128Encrypt.
   * Throws CAS_INVALID_KEY for a key that is not 16 bytes and CAS_INVALID_NONCE for a nonce
   * that is not 16 bytes.
   * @param key 16 byte key from ascon128Key()
   * @param nonce 16 byte nonce, used for this message only
   * @param plaintext
   * @param aad additional authenticated data
   * @returns Buffer
   */

  ascon128EncryptWithAad(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Buffer {
    return ascon128EncryptWithAad(key, nonce, plaintext, aad);
  }

  /**
   * Decrypts `ciphertext || tag` produced by ascon128EncryptWithAad and checks `aad`.
   * Throws CAS_DECRYPTION_FAILED if the key, nonce, ciphertext, tag or AAD do not authenticate.
   * @param key the key passed to ascon128EncryptWithAad
   * @param nonce the nonce passed to ascon128EncryptWithAad
   * @param ciphertext
   * @param aad the AAD passed to ascon128EncryptWithAad
   * @returns Buffer
   */

  ascon128DecryptWithAad(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array): Buffer {
    return ascon128DecryptWithAad(key, nonce, ciphertext, aad);
  }
}
