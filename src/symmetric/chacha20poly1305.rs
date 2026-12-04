use cas_lib::symmetric::{cas_symmetric_encryption::{CASAeadSeal, Chacha20Poly1305AadEncryption, Chacha20Poly1305Encryption}, chacha20poly1305::CASChacha20Poly1305};
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

#[napi]
pub fn chacha20_poly1305_key() -> Buffer {
    <CASChacha20Poly1305 as Chacha20Poly1305Encryption>::generate_key().into()
}

#[napi]
pub fn chacha20_poly1305_nonce() -> Buffer {
    <CASChacha20Poly1305 as Chacha20Poly1305Encryption>::generate_nonce().into()
}

#[napi]
pub fn chacha20_poly1305_encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASChacha20Poly1305 as Chacha20Poly1305Encryption>::encrypt_plaintext(key.to_vec(), nonce.to_vec(), plaintext.to_vec()))
}

#[napi]
pub fn chacha20_poly1305_decrypt(key: &[u8], nonce: &[u8], ciphertext: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASChacha20Poly1305 as Chacha20Poly1305Encryption>::decrypt_ciphertext(key.to_vec(), nonce.to_vec(), ciphertext.to_vec()))
}

#[napi]
pub fn chacha20_poly1305_encrypt_with_aad(key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASChacha20Poly1305 as Chacha20Poly1305AadEncryption>::encrypt_plaintext_with_aad(key.to_vec(), nonce.to_vec(), plaintext.to_vec(), aad.to_vec()))
}

#[napi]
pub fn chacha20_poly1305_decrypt_with_aad(key: &[u8], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASChacha20Poly1305 as Chacha20Poly1305AadEncryption>::decrypt_ciphertext_with_aad(key.to_vec(), nonce.to_vec(), ciphertext.to_vec(), aad.to_vec()))
}

#[napi]
pub fn chacha20_poly1305_seal(key: &[u8], plaintext: &[u8], aad: Option<&[u8]>) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASChacha20Poly1305 as CASAeadSeal>::seal(key.to_vec(), plaintext.to_vec(), aad.map(<[u8]>::to_vec)))
}

#[napi]
pub fn chacha20_poly1305_open(key: &[u8], sealed: &[u8], aad: Option<&[u8]>) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASChacha20Poly1305 as CASAeadSeal>::open(key.to_vec(), sealed.to_vec(), aad.map(<[u8]>::to_vec)))
}

#[test]
fn chacha20_poly1305_aad_encrypt_decrypt_test() {
    let key = chacha20_poly1305_key().to_vec();
    let nonce = chacha20_poly1305_nonce().to_vec();
    let plaintext = b"WelcomeHome".to_vec();
    let aad = b"header".to_vec();
    let ciphertext = chacha20_poly1305_encrypt_with_aad(&key, &nonce, &plaintext, &aad).unwrap().to_vec();
    assert_eq!(chacha20_poly1305_decrypt_with_aad(&key, &nonce, &ciphertext, &aad).unwrap().to_vec(), plaintext);
    assert!(chacha20_poly1305_decrypt_with_aad(&key, &nonce, &ciphertext, b"other").is_err());
    assert_eq!(
        chacha20_poly1305_encrypt_with_aad(&key, &nonce, &plaintext, &vec![]).unwrap().to_vec(),
        chacha20_poly1305_encrypt(&key, &nonce, &plaintext).unwrap().to_vec()
    );
}

#[test]
fn chacha20_poly1305_seal_open_test() {
    let key = chacha20_poly1305_key().to_vec();
    let plaintext = b"WelcomeHome".to_vec();
    let aad = Some(b"header".to_vec());
    let sealed = chacha20_poly1305_seal(&key, &plaintext, aad.as_deref()).unwrap().to_vec();
    assert_eq!(sealed.len(), CASChacha20Poly1305::NONCE_LEN + plaintext.len() + 16);
    assert_eq!(chacha20_poly1305_open(&key, &sealed, aad.as_deref()).unwrap().to_vec(), plaintext);
    assert!(chacha20_poly1305_open(&key, &sealed, None).is_err());

    let unbound = chacha20_poly1305_seal(&key, &plaintext, None).unwrap().to_vec();
    let (nonce, ciphertext) = unbound.split_at(CASChacha20Poly1305::NONCE_LEN);
    assert_eq!(chacha20_poly1305_decrypt(&key, nonce, ciphertext).unwrap().to_vec(), plaintext);
    assert!(chacha20_poly1305_open(&key, &sealed[..CASChacha20Poly1305::NONCE_LEN + 15], None).is_err());
}

#[test]
fn chacha20_poly1305_encrypt_decrypt_test() {
    let key = chacha20_poly1305_key().to_vec();
    let nonce = chacha20_poly1305_nonce().to_vec();
    let plaintext = b"WelcomeHome".to_vec();
    let ciphertext = chacha20_poly1305_encrypt(&key, &nonce, &plaintext).unwrap().to_vec();
    let decrypted_plaintext = chacha20_poly1305_decrypt(&key, &nonce, &ciphertext).unwrap().to_vec();
    assert_eq!(decrypted_plaintext, plaintext)
}

#[test]
fn chacha20_poly1305_decrypt_tampered_ciphertext_fails_test() {
    let key = chacha20_poly1305_key().to_vec();
    let nonce = chacha20_poly1305_nonce().to_vec();
    let plaintext = b"WelcomeHome".to_vec();
    let mut ciphertext = chacha20_poly1305_encrypt(&key, &nonce, &plaintext).unwrap().to_vec();
    ciphertext[0] ^= 0xff;
    assert!(chacha20_poly1305_decrypt(&key, &nonce, &ciphertext).is_err());
}

#[test]
fn chacha20_poly1305_rejects_bad_key_and_nonce_lengths_test() {
    let key = chacha20_poly1305_key().to_vec();
    let nonce = chacha20_poly1305_nonce().to_vec();
    let plaintext = b"WelcomeHome".to_vec();
    // Truncate freshly generated values rather than hard-coding wrong-length ones.
    let short_key = key[..16].to_vec();
    let short_nonce = nonce[..8].to_vec();
    assert!(chacha20_poly1305_encrypt(&short_key, &nonce, &plaintext).is_err());
    assert!(chacha20_poly1305_encrypt(&key, &short_nonce, &plaintext).is_err());
}
