use cas_lib::symmetric::{aes_gcm_siv::{CASAES128SIV, CASAES256SIV}, cas_symmetric_encryption::{CASAES128SIVAadEncryption, CASAES128SIVEncryption, CASAES256SIVAadEncryption, CASAES256SIVEncryption, CASAeadSeal}};
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

#[napi]
pub fn aes128_gcm_siv_key() -> Buffer {
    <CASAES128SIV as CASAES128SIVEncryption>::generate_key().into()
}

#[napi]
pub fn aes256_gcm_siv_key() -> Buffer {
    <CASAES256SIV as CASAES256SIVEncryption>::generate_key().into()
}

#[napi]
pub fn aes_gcm_siv_nonce() -> Buffer {
    <CASAES256SIV as CASAES256SIVEncryption>::generate_nonce().into()
}

#[napi]
pub fn aes128_gcm_siv_encrypt(aes_key: &[u8], nonce: &[u8], plaintext: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES128SIV as CASAES128SIVEncryption>::encrypt_plaintext(aes_key.to_vec(), nonce.to_vec(), plaintext.to_vec()))
}

#[napi]
pub fn aes128_gcm_siv_decrypt(aes_key: &[u8], nonce: &[u8], ciphertext: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES128SIV as CASAES128SIVEncryption>::decrypt_ciphertext(aes_key.to_vec(), nonce.to_vec(), ciphertext.to_vec()))
}

#[napi]
pub fn aes256_gcm_siv_encrypt(aes_key: &[u8], nonce: &[u8], plaintext: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES256SIV as CASAES256SIVEncryption>::encrypt_plaintext(aes_key.to_vec(), nonce.to_vec(), plaintext.to_vec()))
}

#[napi]
pub fn aes256_gcm_siv_decrypt(aes_key: &[u8], nonce: &[u8], ciphertext: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES256SIV as CASAES256SIVEncryption>::decrypt_ciphertext(aes_key.to_vec(), nonce.to_vec(), ciphertext.to_vec()))
}

#[napi]
pub fn aes128_gcm_siv_encrypt_with_aad(aes_key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES128SIV as CASAES128SIVAadEncryption>::encrypt_plaintext_with_aad(aes_key.to_vec(), nonce.to_vec(), plaintext.to_vec(), aad.to_vec()))
}

#[napi]
pub fn aes128_gcm_siv_decrypt_with_aad(aes_key: &[u8], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES128SIV as CASAES128SIVAadEncryption>::decrypt_ciphertext_with_aad(aes_key.to_vec(), nonce.to_vec(), ciphertext.to_vec(), aad.to_vec()))
}

#[napi]
pub fn aes256_gcm_siv_encrypt_with_aad(aes_key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES256SIV as CASAES256SIVAadEncryption>::encrypt_plaintext_with_aad(aes_key.to_vec(), nonce.to_vec(), plaintext.to_vec(), aad.to_vec()))
}

#[napi]
pub fn aes256_gcm_siv_decrypt_with_aad(aes_key: &[u8], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES256SIV as CASAES256SIVAadEncryption>::decrypt_ciphertext_with_aad(aes_key.to_vec(), nonce.to_vec(), ciphertext.to_vec(), aad.to_vec()))
}

#[napi]
pub fn aes128_gcm_siv_seal(aes_key: &[u8], plaintext: &[u8], aad: Option<&[u8]>) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES128SIV as CASAeadSeal>::seal(aes_key.to_vec(), plaintext.to_vec(), aad.map(<[u8]>::to_vec)))
}

#[napi]
pub fn aes128_gcm_siv_open(aes_key: &[u8], sealed: &[u8], aad: Option<&[u8]>) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES128SIV as CASAeadSeal>::open(aes_key.to_vec(), sealed.to_vec(), aad.map(<[u8]>::to_vec)))
}

#[napi]
pub fn aes256_gcm_siv_seal(aes_key: &[u8], plaintext: &[u8], aad: Option<&[u8]>) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES256SIV as CASAeadSeal>::seal(aes_key.to_vec(), plaintext.to_vec(), aad.map(<[u8]>::to_vec)))
}

#[napi]
pub fn aes256_gcm_siv_open(aes_key: &[u8], sealed: &[u8], aad: Option<&[u8]>) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES256SIV as CASAeadSeal>::open(aes_key.to_vec(), sealed.to_vec(), aad.map(<[u8]>::to_vec)))
}

#[napi]
pub fn aes128_gcm_siv_key_from_x25519_shared_secret(shared_secret: &[u8], public_key_a: &[u8], public_key_b: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES128SIV as CASAES128SIVEncryption>::key_from_x25519_shared_secret(shared_secret.to_vec(), public_key_a.to_vec(), public_key_b.to_vec()))
}

#[napi]
pub fn aes256_gcm_siv_key_from_x25519_shared_secret(shared_secret: &[u8], public_key_a: &[u8], public_key_b: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES256SIV as CASAES256SIVEncryption>::key_from_x25519_shared_secret(shared_secret.to_vec(), public_key_a.to_vec(), public_key_b.to_vec()))
}

#[napi]
pub fn aes128_gcm_siv_key_from_vec(key_slice: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES128SIV as CASAES128SIVEncryption>::key_from_vec(key_slice.to_vec()))
}

#[napi]
pub fn aes256_gcm_siv_key_from_vec(key_slice: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES256SIV as CASAES256SIVEncryption>::key_from_vec(key_slice.to_vec()))
}

#[test]
fn aes128_gcm_siv_encrypt_decrypt_test() {
    let aes_key = aes128_gcm_siv_key().to_vec();
    let nonce = aes_gcm_siv_nonce().to_vec();
    let plaintext = b"WelcomeHome".to_vec();
    let ciphertext = aes128_gcm_siv_encrypt(&aes_key, &nonce, &plaintext).unwrap().to_vec();
    let decrypted_plaintext = aes128_gcm_siv_decrypt(&aes_key, &nonce, &ciphertext).unwrap().to_vec();
    assert_eq!(decrypted_plaintext, plaintext)
}

#[test]
fn aes256_gcm_siv_encrypt_decrypt_test() {
    let aes_key = aes256_gcm_siv_key().to_vec();
    let nonce = aes_gcm_siv_nonce().to_vec();
    let plaintext = b"WelcomeHome".to_vec();
    let ciphertext = aes256_gcm_siv_encrypt(&aes_key, &nonce, &plaintext).unwrap().to_vec();
    let decrypted_plaintext = aes256_gcm_siv_decrypt(&aes_key, &nonce, &ciphertext).unwrap().to_vec();
    assert_eq!(decrypted_plaintext, plaintext)
}

#[test]
fn aes_gcm_siv_aad_encrypt_decrypt_test() {
    let plaintext = b"WelcomeHome".to_vec();
    let aad = b"header".to_vec();
    let nonce = aes_gcm_siv_nonce().to_vec();

    let key128 = aes128_gcm_siv_key().to_vec();
    let ciphertext128 = aes128_gcm_siv_encrypt_with_aad(&key128, &nonce, &plaintext, &aad).unwrap().to_vec();
    assert_eq!(aes128_gcm_siv_decrypt_with_aad(&key128, &nonce, &ciphertext128, &aad).unwrap().to_vec(), plaintext);
    assert!(aes128_gcm_siv_decrypt_with_aad(&key128, &nonce, &ciphertext128, &b"other".to_vec()).is_err());
    assert_eq!(
        aes128_gcm_siv_encrypt_with_aad(&key128, &nonce, &plaintext, &vec![]).unwrap().to_vec(),
        aes128_gcm_siv_encrypt(&key128, &nonce, &plaintext).unwrap().to_vec()
    );

    let key256 = aes256_gcm_siv_key().to_vec();
    let ciphertext256 = aes256_gcm_siv_encrypt_with_aad(&key256, &nonce, &plaintext, &aad).unwrap().to_vec();
    assert_eq!(aes256_gcm_siv_decrypt_with_aad(&key256, &nonce, &ciphertext256, &aad).unwrap().to_vec(), plaintext);
    assert!(aes256_gcm_siv_decrypt_with_aad(&key256, &nonce, &ciphertext256, &vec![]).is_err());
    assert_eq!(
        aes256_gcm_siv_encrypt_with_aad(&key256, &nonce, &plaintext, &vec![]).unwrap().to_vec(),
        aes256_gcm_siv_encrypt(&key256, &nonce, &plaintext).unwrap().to_vec()
    );
}

#[test]
fn aes_gcm_siv_seal_open_test() {
    let plaintext = b"WelcomeHome".to_vec();
    let aad = Some(b"header".to_vec());

    let key128 = aes128_gcm_siv_key().to_vec();
    let sealed128 = aes128_gcm_siv_seal(&key128, &plaintext, aad.as_deref()).unwrap().to_vec();
    assert_eq!(sealed128.len(), CASAES128SIV::NONCE_LEN + plaintext.len() + 16);
    assert_eq!(aes128_gcm_siv_open(&key128, &sealed128, aad.as_deref()).unwrap().to_vec(), plaintext);
    assert!(aes128_gcm_siv_open(&key128, &sealed128, None).is_err());

    let key256 = aes256_gcm_siv_key().to_vec();
    let sealed256 = aes256_gcm_siv_seal(&key256, &plaintext, None).unwrap().to_vec();
    assert_eq!(aes256_gcm_siv_open(&key256, &sealed256, None).unwrap().to_vec(), plaintext);
    let (nonce, ciphertext) = sealed256.split_at(CASAES256SIV::NONCE_LEN);
    assert_eq!(aes256_gcm_siv_decrypt(&key256, nonce, ciphertext).unwrap().to_vec(), plaintext);
    assert!(aes256_gcm_siv_open(&key256, &sealed256[..CASAES256SIV::NONCE_LEN + 15], None).is_err());
}

#[test]
fn aes256_gcm_siv_decrypt_tampered_ciphertext_fails_test() {
    let aes_key = aes256_gcm_siv_key().to_vec();
    let nonce = aes_gcm_siv_nonce().to_vec();
    let plaintext = b"WelcomeHome".to_vec();
    let mut ciphertext = aes256_gcm_siv_encrypt(&aes_key, &nonce, &plaintext).unwrap().to_vec();
    ciphertext[0] ^= 0xff;
    assert!(aes256_gcm_siv_decrypt(&aes_key, &nonce, &ciphertext).is_err());
}

#[test]
fn aes_gcm_siv_key_from_x25519_shared_secret_test() {
    use crate::key_exchange::x25519::{x25519_diffie_hellman, x25519_generate_secret_and_public_key};
    let alice = x25519_generate_secret_and_public_key();
    let bob = x25519_generate_secret_and_public_key();
    let alice_shared_secret = x25519_diffie_hellman(&alice.secret_key, &bob.public_key).unwrap().to_vec();
    let bob_shared_secret = x25519_diffie_hellman(&bob.secret_key, &alice.public_key).unwrap().to_vec();

    // Each side passes its own public key first; the order must not matter.
    let alice_key_128 = aes128_gcm_siv_key_from_x25519_shared_secret(&alice_shared_secret, &alice.public_key, &bob.public_key).unwrap().to_vec();
    let bob_key_128 = aes128_gcm_siv_key_from_x25519_shared_secret(&bob_shared_secret, &bob.public_key, &alice.public_key).unwrap().to_vec();
    assert_eq!(alice_key_128.len(), 16);
    assert_eq!(alice_key_128, bob_key_128);

    let alice_key_256 = aes256_gcm_siv_key_from_x25519_shared_secret(&alice_shared_secret, &alice.public_key, &bob.public_key).unwrap().to_vec();
    let bob_key_256 = aes256_gcm_siv_key_from_x25519_shared_secret(&bob_shared_secret, &bob.public_key, &alice.public_key).unwrap().to_vec();
    assert_eq!(alice_key_256.len(), 32);
    assert_eq!(alice_key_256, bob_key_256);
    assert_ne!(alice_key_256[..16], alice_key_128[..]);

    let gcm_key_256 = crate::symmetric::aes::aes_256_key_from_x25519_shared_secret(&alice_shared_secret, &alice.public_key, &bob.public_key).unwrap().to_vec();
    let gcm_key_128 = crate::symmetric::aes::aes_128_key_from_x25519_shared_secret(&alice_shared_secret, &alice.public_key, &bob.public_key).unwrap().to_vec();
    assert_ne!(gcm_key_256, alice_key_256);
    assert_ne!(gcm_key_128, alice_key_128);

    let nonce = aes_gcm_siv_nonce().to_vec();
    let plaintext = b"WelcomeHome".to_vec();
    let ciphertext = aes256_gcm_siv_encrypt(&alice_key_256, &nonce, &plaintext).unwrap().to_vec();
    let decrypted = aes256_gcm_siv_decrypt(&bob_key_256, &nonce, &ciphertext).unwrap().to_vec();
    assert_eq!(decrypted, plaintext);
}

#[test]
fn aes_gcm_siv_key_from_vec_rejects_bad_length_test() {
    assert!(aes128_gcm_siv_key_from_vec(&vec![0u8; 15]).is_err());
    assert!(aes256_gcm_siv_key_from_vec(&vec![0u8; 31]).is_err());
    assert!(aes128_gcm_siv_key_from_vec(&vec![0u8; 16]).is_ok());
    assert!(aes256_gcm_siv_key_from_vec(&vec![0u8; 32]).is_ok());
}
