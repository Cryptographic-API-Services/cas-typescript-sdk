
use cas_lib::signatures::cas_ed25519::Ed25519ByteKeyPair;
use cas_lib::signatures::ed25519::{get_ed25519_key_pair, ed25519_sign_with_key_pair, ed25519_verify_with_key_pair, ed25519_verify_with_public_key};
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

#[napi(object, js_name = "CASED25519KeyPairResult")]
pub struct CASED25519KeyPairResult {
    pub private_key: Buffer,
    pub public_key: Buffer,
}

impl From<Ed25519ByteKeyPair> for CASED25519KeyPairResult {
    fn from(result: Ed25519ByteKeyPair) -> Self {
        CASED25519KeyPairResult {
            private_key: result.key_pair.into(),
            public_key: result.public_key.into()
        }
    }
}

#[napi]
pub fn generate_ed25519_keys() -> CASED25519KeyPairResult {
    return get_ed25519_key_pair().into();
}

#[napi]
pub fn sign_ed25519(private_key: &[u8], message: &[u8]) -> crate::Result<Buffer> {
    let signature = crate::map_cas_err(ed25519_sign_with_key_pair(private_key.to_vec(), message.to_vec()))?;
    Ok(signature.signature.into()) // Ed25519ByteSignature has a field named `signature: Vec<u8>`
}

#[napi]
pub fn verify_ed25519(public_key: &[u8], message: &[u8], signature: &[u8]) -> crate::Result<bool> {
    crate::map_cas_err(ed25519_verify_with_public_key(public_key.to_vec(), signature.to_vec(), message.to_vec()))
}

#[napi]
pub fn verify_ed25519_with_key_pair(key_pair: &[u8], message: &[u8], signature: &[u8]) -> crate::Result<bool> {
    crate::map_cas_err(ed25519_verify_with_key_pair(key_pair.to_vec(), signature.to_vec(), message.to_vec()))
}

#[test]
fn ed25519_sign_verify_test() {
    let key_pair = generate_ed25519_keys();
    let message = "NotMyDataToHash".as_bytes().to_vec();
    let signature = sign_ed25519(&key_pair.private_key, &message).unwrap().to_vec();
    let verified = verify_ed25519(&key_pair.public_key, &message, &signature).unwrap();
    assert_eq!(true, verified);
}

#[test]
fn ed25519_verify_with_key_pair_test() {
    let key_pair = generate_ed25519_keys();
    let message = "NotMyDataToHash".as_bytes().to_vec();
    let signature = sign_ed25519(&key_pair.private_key, &message).unwrap().to_vec();
    let verified = verify_ed25519_with_key_pair(&key_pair.private_key, &message, &signature).unwrap();
    assert_eq!(true, verified);
}

#[test]
fn ed25519_verify_with_key_pair_fail_test() {
    let key_pair = generate_ed25519_keys();
    let message = "NotMyDataToHash".as_bytes().to_vec();
    let signature = sign_ed25519(&key_pair.private_key, &message).unwrap().to_vec();
    let tampered_message = "NotMyDataToHash2".as_bytes().to_vec();
    let verified = verify_ed25519_with_key_pair(&key_pair.private_key, &tampered_message, &signature).unwrap();
    assert_eq!(false, verified);
}

#[test]
fn ed25519_verify_with_key_pair_rejects_bad_lengths_test() {
    let key_pair = generate_ed25519_keys();
    let message = "NotMyDataToHash".as_bytes().to_vec();
    let signature = sign_ed25519(&key_pair.private_key, &message).unwrap().to_vec();
    assert!(verify_ed25519_with_key_pair(&vec![0u8; 10], &message, &signature).is_err());
    assert!(verify_ed25519_with_key_pair(&key_pair.private_key, &message, &vec![0u8; 10]).is_err());
}

#[test]
fn ed25519_verify_fail_test() {
    let key_pair = generate_ed25519_keys();
    let message = "NotMyDataToHash".as_bytes().to_vec();
    let signature = sign_ed25519(&key_pair.private_key, &message).unwrap().to_vec();
    let tampered_message = "NotMyDataToHash2".as_bytes().to_vec();
    let verified = verify_ed25519(&key_pair.public_key, &tampered_message, &signature).unwrap();
    assert_eq!(false, verified);
}
