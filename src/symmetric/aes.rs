use cas_lib::symmetric::{aes::{CASAES128, CASAES256}, cas_symmetric_encryption::{CASAES128AadEncryption, CASAES128Encryption, CASAES256AadEncryption, CASAES256Encryption, CASAeadSeal}};
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

#[napi]
pub fn aes_nonce() -> Buffer {
    <CASAES256 as CASAES256Encryption>::generate_nonce().to_vec().into()
}

#[napi]
pub fn aes128_key() -> Buffer {
    <CASAES128 as CASAES128Encryption>::generate_key().to_vec().into()
}

#[napi]
pub fn aes256_key() -> Buffer {
    <CASAES256 as CASAES256Encryption>::generate_key().to_vec().into()
}

#[napi]
pub fn aes128_encrypt(aes_key: &[u8], nonce: &[u8], plaintext: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES128 as CASAES128Encryption>::encrypt_plaintext(aes_key.to_vec(), nonce.to_vec(), plaintext.to_vec()))
}

#[napi]
pub fn aes128_decrypt(aes_key: &[u8], nonce: &[u8], ciphertext: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES128 as CASAES128Encryption>::decrypt_ciphertext(aes_key.to_vec(), nonce.to_vec(), ciphertext.to_vec()))
}

#[napi]
pub fn aes256_encrypt(aes_key: &[u8], nonce: &[u8], plaintext: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES256 as CASAES256Encryption>::encrypt_plaintext(aes_key.to_vec(), nonce.to_vec(), plaintext.to_vec()))
}

#[napi]
pub fn aes256_decrypt(aes_key: &[u8], nonce: &[u8], ciphertext: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES256 as CASAES256Encryption>::decrypt_ciphertext(aes_key.to_vec(), nonce.to_vec(), ciphertext.to_vec()))
}

#[napi]
pub fn aes128_encrypt_with_aad(aes_key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES128 as CASAES128AadEncryption>::encrypt_plaintext_with_aad(aes_key.to_vec(), nonce.to_vec(), plaintext.to_vec(), aad.to_vec()))
}

#[napi]
pub fn aes128_decrypt_with_aad(aes_key: &[u8], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES128 as CASAES128AadEncryption>::decrypt_ciphertext_with_aad(aes_key.to_vec(), nonce.to_vec(), ciphertext.to_vec(), aad.to_vec()))
}

#[napi]
pub fn aes256_encrypt_with_aad(aes_key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES256 as CASAES256AadEncryption>::encrypt_plaintext_with_aad(aes_key.to_vec(), nonce.to_vec(), plaintext.to_vec(), aad.to_vec()))
}

#[napi]
pub fn aes256_decrypt_with_aad(aes_key: &[u8], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES256 as CASAES256AadEncryption>::decrypt_ciphertext_with_aad(aes_key.to_vec(), nonce.to_vec(), ciphertext.to_vec(), aad.to_vec()))
}

#[napi]
pub fn aes128_seal(aes_key: &[u8], plaintext: &[u8], aad: Option<&[u8]>) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES128 as CASAeadSeal>::seal(aes_key.to_vec(), plaintext.to_vec(), aad.map(<[u8]>::to_vec)))
}

#[napi]
pub fn aes128_open(aes_key: &[u8], sealed: &[u8], aad: Option<&[u8]>) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES128 as CASAeadSeal>::open(aes_key.to_vec(), sealed.to_vec(), aad.map(<[u8]>::to_vec)))
}

#[napi]
pub fn aes256_seal(aes_key: &[u8], plaintext: &[u8], aad: Option<&[u8]>) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES256 as CASAeadSeal>::seal(aes_key.to_vec(), plaintext.to_vec(), aad.map(<[u8]>::to_vec)))
}

#[napi]
pub fn aes256_open(aes_key: &[u8], sealed: &[u8], aad: Option<&[u8]>) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES256 as CASAeadSeal>::open(aes_key.to_vec(), sealed.to_vec(), aad.map(<[u8]>::to_vec)))
}

#[napi]
pub fn aes_256_key_from_x25519_shared_secret(
    shared_secret: &[u8],
    public_key_a: &[u8],
    public_key_b: &[u8],
) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES256 as CASAES256Encryption>::key_from_x25519_shared_secret(shared_secret.to_vec(), public_key_a.to_vec(), public_key_b.to_vec()))
}

#[napi]
pub fn aes_128_key_from_x25519_shared_secret(
    shared_secret: &[u8],
    public_key_a: &[u8],
    public_key_b: &[u8],
) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES128 as CASAES128Encryption>::key_from_x25519_shared_secret(shared_secret.to_vec(), public_key_a.to_vec(), public_key_b.to_vec()))
}

#[napi]
pub fn aes128_key_from_vec(key_slice: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES128 as CASAES128Encryption>::key_from_vec(key_slice.to_vec()))
}

#[napi]
pub fn aes256_key_from_vec(key_slice: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES256 as CASAES256Encryption>::key_from_vec(key_slice.to_vec()))
}

#[test]
fn aes_key_from_vec_rejects_bad_length_test() {
    assert!(aes128_key_from_vec(&vec![0u8; 15]).is_err());
    assert!(aes256_key_from_vec(&vec![0u8; 31]).is_err());
    assert!(aes128_key_from_vec(&vec![0u8; 16]).is_ok());
    assert!(aes256_key_from_vec(&vec![0u8; 32]).is_ok());
}

#[test]
fn aes128_encrypt_decrypt_test() {
    let aes_key = aes128_key().to_vec();
    let nonce = aes_nonce().to_vec();
    let plaintext = b"WelcomeHome".to_vec();
    let ciphertext = aes128_encrypt(&aes_key, &nonce, &plaintext).unwrap().to_vec();
    let decrypted_plaintext = aes128_decrypt(&aes_key, &nonce, &ciphertext).unwrap().to_vec();
    assert_eq!(decrypted_plaintext, plaintext)
}

#[test]
fn aes256_encrypt_decrypt_test() {
    let aes_key = aes256_key().to_vec();
    let nonce = aes_nonce().to_vec();
    let plaintext = b"WelcomeHome".to_vec();
    let ciphertext = aes256_encrypt(&aes_key, &nonce, &plaintext).unwrap().to_vec();
    let decrypted_plaintext = aes256_decrypt(&aes_key, &nonce, &ciphertext).unwrap().to_vec();
    assert_eq!(decrypted_plaintext, plaintext)
}

#[test]
fn aes_aad_encrypt_decrypt_test() {
    let plaintext = b"WelcomeHome".to_vec();
    let aad = b"header".to_vec();
    let nonce = aes_nonce().to_vec();

    let key128 = aes128_key().to_vec();
    let ciphertext128 = aes128_encrypt_with_aad(&key128, &nonce, &plaintext, &aad).unwrap().to_vec();
    assert_eq!(aes128_decrypt_with_aad(&key128, &nonce, &ciphertext128, &aad).unwrap().to_vec(), plaintext);
    assert!(aes128_decrypt_with_aad(&key128, &nonce, &ciphertext128, &b"other".to_vec()).is_err());
    assert_eq!(
        aes128_encrypt_with_aad(&key128, &nonce, &plaintext, &vec![]).unwrap().to_vec(),
        aes128_encrypt(&key128, &nonce, &plaintext).unwrap().to_vec()
    );

    let key256 = aes256_key().to_vec();
    let ciphertext256 = aes256_encrypt_with_aad(&key256, &nonce, &plaintext, &aad).unwrap().to_vec();
    assert_eq!(aes256_decrypt_with_aad(&key256, &nonce, &ciphertext256, &aad).unwrap().to_vec(), plaintext);
    assert!(aes256_decrypt_with_aad(&key256, &nonce, &ciphertext256, &vec![]).is_err());
    assert_eq!(
        aes256_encrypt_with_aad(&key256, &nonce, &plaintext, &vec![]).unwrap().to_vec(),
        aes256_encrypt(&key256, &nonce, &plaintext).unwrap().to_vec()
    );
}

#[test]
fn aes_seal_open_test() {
    let plaintext = b"WelcomeHome".to_vec();
    let aad = Some(b"header".to_vec());

    let key128 = aes128_key().to_vec();
    let sealed128 = aes128_seal(&key128, &plaintext, aad.as_deref()).unwrap().to_vec();
    assert_eq!(sealed128.len(), CASAES128::NONCE_LEN + plaintext.len() + 16);
    assert_eq!(aes128_open(&key128, &sealed128, aad.as_deref()).unwrap().to_vec(), plaintext);
    assert!(aes128_open(&key128, &sealed128, None).is_err());

    let key256 = aes256_key().to_vec();
    let sealed256 = aes256_seal(&key256, &plaintext, None).unwrap().to_vec();
    assert_eq!(aes256_open(&key256, &sealed256, None).unwrap().to_vec(), plaintext);
    let (nonce, ciphertext) = sealed256.split_at(CASAES256::NONCE_LEN);
    assert_eq!(aes256_decrypt(&key256, nonce, ciphertext).unwrap().to_vec(), plaintext);
    assert!(aes256_open(&key256, &sealed256[..CASAES256::NONCE_LEN + 15], None).is_err());
}

#[test]
fn aes_256_key_from_x25519_shared_secret_test() {
    use crate::key_exchange::x25519::{x25519_diffie_hellman, x25519_generate_secret_and_public_key};
    let alice = x25519_generate_secret_and_public_key();
    let bob = x25519_generate_secret_and_public_key();
    let alice_shared_secret = x25519_diffie_hellman(&alice.secret_key, &bob.public_key).unwrap().to_vec();
    let bob_shared_secret = x25519_diffie_hellman(&bob.secret_key, &alice.public_key).unwrap().to_vec();

    let alice_key = aes_256_key_from_x25519_shared_secret(&alice_shared_secret, &alice.public_key, &bob.public_key).unwrap().to_vec();
    // Bob passes the public keys in the opposite order and must still derive the same key.
    let bob_key = aes_256_key_from_x25519_shared_secret(&bob_shared_secret, &bob.public_key, &alice.public_key).unwrap().to_vec();
    assert_eq!(alice_key.len(), 32);
    assert_eq!(alice_key, bob_key);
}

#[test]
fn aes_key_from_x25519_shared_secret_is_bound_to_cipher_and_public_keys_test() {
    use crate::key_exchange::x25519::{x25519_diffie_hellman, x25519_generate_secret_and_public_key};
    let alice = x25519_generate_secret_and_public_key();
    let bob = x25519_generate_secret_and_public_key();
    let mallory = x25519_generate_secret_and_public_key();
    let shared_secret = x25519_diffie_hellman(&alice.secret_key, &bob.public_key).unwrap().to_vec();

    let key_256 = aes_256_key_from_x25519_shared_secret(&shared_secret, &alice.public_key, &bob.public_key).unwrap().to_vec();
    let key_128 = aes_128_key_from_x25519_shared_secret(&shared_secret, &alice.public_key, &bob.public_key).unwrap().to_vec();
    assert_ne!(key_256[..16], key_128[..]);

    let key_other_peer = aes_256_key_from_x25519_shared_secret(&shared_secret, &alice.public_key, &mallory.public_key).unwrap().to_vec();
    assert_ne!(key_256, key_other_peer);

    assert!(aes_256_key_from_x25519_shared_secret(&vec![0u8; 32], &alice.public_key, &bob.public_key).is_err());
    assert!(aes_128_key_from_x25519_shared_secret(&shared_secret, &alice.public_key, &vec![0u8; 31]).is_err());
}

#[test]
fn aes_128_key_from_x25519_shared_secret_test() {
    use crate::key_exchange::x25519::{x25519_diffie_hellman, x25519_generate_secret_and_public_key};
    let alice = x25519_generate_secret_and_public_key();
    let bob = x25519_generate_secret_and_public_key();
    let alice_shared_secret = x25519_diffie_hellman(&alice.secret_key, &bob.public_key).unwrap().to_vec();
    let bob_shared_secret = x25519_diffie_hellman(&bob.secret_key, &alice.public_key).unwrap().to_vec();

    let alice_key = aes_128_key_from_x25519_shared_secret(&alice_shared_secret, &alice.public_key, &bob.public_key).unwrap().to_vec();
    let bob_key = aes_128_key_from_x25519_shared_secret(&bob_shared_secret, &bob.public_key, &alice.public_key).unwrap().to_vec();
    assert_eq!(alice_key.len(), 16);
    assert_eq!(alice_key, bob_key);
}
