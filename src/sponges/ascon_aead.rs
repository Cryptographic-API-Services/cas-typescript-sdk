
use cas_lib::sponges::{ascon_aead::AsconAead, cas_ascon_aead::{CASAsconAead, CASAsconAeadAad}};
use cas_lib::symmetric::cas_symmetric_encryption::CASAeadSeal;
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

#[napi]
pub fn ascon128_key_generate() -> Buffer {
    <AsconAead as CASAsconAead>::generate_key().to_vec().into()
}

#[test]
fn test_ascon128_key_generate() {
    let key = ascon128_key_generate().to_vec();
    assert_eq!(key.len(), 16);
}

#[napi]
pub fn ascon128_nonce_generate() -> Buffer {
    <AsconAead as CASAsconAead>::generate_nonce().to_vec().into()
}

#[test]
pub fn test_ascon128_nonce_generate() {
    let nonce = ascon128_nonce_generate().to_vec();
    assert_eq!(nonce.len(), 16);
}

#[napi]
pub fn ascon128_encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<AsconAead as CASAsconAead>::encrypt(key.to_vec(), nonce.to_vec(), plaintext.to_vec()))
}

#[test]
pub fn test_ascon128_encrypt() {
    let key = <AsconAead as CASAsconAead>::generate_key();
    let nonce = <AsconAead as CASAsconAead>::generate_nonce();
    let plaintext = b"Hello, World!";
    let ciphertext = ascon128_encrypt(
        &key,
        &nonce,
        plaintext).unwrap().to_vec();
    assert_ne!(ciphertext, plaintext.to_vec());
}

#[napi]
pub fn ascon128_decrypt(key: &[u8], nonce: &[u8], ciphertext: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<AsconAead as CASAsconAead>::decrypt(key.to_vec(), nonce.to_vec(), ciphertext.to_vec()))
}

#[test]
pub fn test_ascon128_decrypt() {
    let key = <AsconAead as CASAsconAead>::generate_key();
    let nonce = <AsconAead as CASAsconAead>::generate_nonce();
    let plaintext = b"Hello, World!";
    let ciphertext = ascon128_encrypt(
        &key,
        &nonce,
        plaintext).unwrap().to_vec();
    let decrypted = ascon128_decrypt(
        &key,
        &nonce,
        &ciphertext).unwrap().to_vec();
    assert_eq!(decrypted, plaintext.to_vec());
}

#[napi]
pub fn ascon128_encrypt_with_aad(key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<AsconAead as CASAsconAeadAad>::encrypt_plaintext_with_aad(key.to_vec(), nonce.to_vec(), plaintext.to_vec(), aad.to_vec()))
}

#[napi]
pub fn ascon128_decrypt_with_aad(key: &[u8], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<AsconAead as CASAsconAeadAad>::decrypt_ciphertext_with_aad(key.to_vec(), nonce.to_vec(), ciphertext.to_vec(), aad.to_vec()))
}

#[test]
pub fn test_ascon128_aad_encrypt_decrypt() {
    let key = ascon128_key_generate().to_vec();
    let nonce = ascon128_nonce_generate().to_vec();
    let plaintext = b"Hello, World!".to_vec();
    let aad = b"header".to_vec();
    let ciphertext = ascon128_encrypt_with_aad(&key, &nonce, &plaintext, &aad).unwrap().to_vec();
    assert_eq!(ascon128_decrypt_with_aad(&key, &nonce, &ciphertext, &aad).unwrap().to_vec(), plaintext);
    assert!(ascon128_decrypt_with_aad(&key, &nonce, &ciphertext, b"other").is_err());
    assert_eq!(
        ascon128_encrypt_with_aad(&key, &nonce, &plaintext, &vec![]).unwrap().to_vec(),
        ascon128_encrypt(&key, &nonce, &plaintext).unwrap().to_vec()
    );
}

#[napi]
pub fn ascon128_seal(key: &[u8], plaintext: &[u8], aad: Option<&[u8]>) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<AsconAead as CASAeadSeal>::seal(key.to_vec(), plaintext.to_vec(), aad.map(<[u8]>::to_vec)))
}

#[napi]
pub fn ascon128_open(key: &[u8], sealed: &[u8], aad: Option<&[u8]>) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<AsconAead as CASAeadSeal>::open(key.to_vec(), sealed.to_vec(), aad.map(<[u8]>::to_vec)))
}

#[test]
pub fn test_ascon128_seal_open() {
    let key = ascon128_key_generate().to_vec();
    let plaintext = b"Hello, World!".to_vec();
    let aad = Some(b"header".to_vec());
    let sealed = ascon128_seal(&key, &plaintext, aad.as_deref()).unwrap().to_vec();
    assert_eq!(sealed.len(), AsconAead::NONCE_LEN + plaintext.len() + 16);
    assert_eq!(ascon128_open(&key, &sealed, aad.as_deref()).unwrap().to_vec(), plaintext);
    assert!(ascon128_open(&key, &sealed, None).is_err());

    let unbound = ascon128_seal(&key, &plaintext, None).unwrap().to_vec();
    let (nonce, ciphertext) = unbound.split_at(AsconAead::NONCE_LEN);
    assert_eq!(ascon128_decrypt(&key, nonce, ciphertext).unwrap().to_vec(), plaintext);
    assert!(ascon128_open(&key, &sealed[..AsconAead::NONCE_LEN + 15], None).is_err());
}