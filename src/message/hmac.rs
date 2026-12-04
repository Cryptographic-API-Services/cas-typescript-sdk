use cas_lib::message::{
    cas_hmac::CASHMAC,
    hmac::{HMACSha256, HMACSha384, HMACSha3_256, HMACSha3_384, HMACSha3_512, HMACSha512},
};
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

#[napi]
pub fn hmac_sha2_256_sign(key: &[u8], message: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<HMACSha256 as CASHMAC>::sign(key.to_vec(), message.to_vec()))
}

#[napi]
pub fn hmac_sha2_256_verify(key: &[u8], message: &[u8], signature: &[u8]) -> crate::Result<bool> {
    crate::map_cas_err(<HMACSha256 as CASHMAC>::verify(key.to_vec(), message.to_vec(), signature.to_vec()))
}

#[napi]
pub fn hmac_sha2_512_sign(key: &[u8], message: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<HMACSha512 as CASHMAC>::sign(key.to_vec(), message.to_vec()))
}

#[napi]
pub fn hmac_sha2_512_verify(key: &[u8], message: &[u8], signature: &[u8]) -> crate::Result<bool> {
    crate::map_cas_err(<HMACSha512 as CASHMAC>::verify(key.to_vec(), message.to_vec(), signature.to_vec()))
}

#[napi]
pub fn hmac_sha2_384_sign(key: &[u8], message: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<HMACSha384 as CASHMAC>::sign(key.to_vec(), message.to_vec()))
}

#[napi]
pub fn hmac_sha2_384_verify(key: &[u8], message: &[u8], signature: &[u8]) -> crate::Result<bool> {
    crate::map_cas_err(<HMACSha384 as CASHMAC>::verify(key.to_vec(), message.to_vec(), signature.to_vec()))
}

#[napi]
pub fn hmac_sha3_256_sign(key: &[u8], message: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<HMACSha3_256 as CASHMAC>::sign(key.to_vec(), message.to_vec()))
}

#[napi]
pub fn hmac_sha3_256_verify(key: &[u8], message: &[u8], signature: &[u8]) -> crate::Result<bool> {
    crate::map_cas_err(<HMACSha3_256 as CASHMAC>::verify(key.to_vec(), message.to_vec(), signature.to_vec()))
}

#[napi]
pub fn hmac_sha3_384_sign(key: &[u8], message: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<HMACSha3_384 as CASHMAC>::sign(key.to_vec(), message.to_vec()))
}

#[napi]
pub fn hmac_sha3_384_verify(key: &[u8], message: &[u8], signature: &[u8]) -> crate::Result<bool> {
    crate::map_cas_err(<HMACSha3_384 as CASHMAC>::verify(key.to_vec(), message.to_vec(), signature.to_vec()))
}

#[napi]
pub fn hmac_sha3_512_sign(key: &[u8], message: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<HMACSha3_512 as CASHMAC>::sign(key.to_vec(), message.to_vec()))
}

#[napi]
pub fn hmac_sha3_512_verify(key: &[u8], message: &[u8], signature: &[u8]) -> crate::Result<bool> {
    crate::map_cas_err(<HMACSha3_512 as CASHMAC>::verify(key.to_vec(), message.to_vec(), signature.to_vec()))
}

#[test]
fn hmac_sha2_256_sign_and_verify_test() {
    let key = b"ThisIsMyKeyForHmac".to_vec();
    let message = b"ThisIsMyMessageToSign".to_vec();
    let signature = hmac_sha2_256_sign(&key, &message).unwrap().to_vec();
    let result = hmac_sha2_256_verify(&key, &message, &signature).unwrap();
    assert_eq!(true, result);
}

#[test]
fn hmac_sha2_512_sign_and_verify_test() {
    let key = b"ThisIsMyKeyForHmac".to_vec();
    let message = b"ThisIsMyMessageToSign".to_vec();
    let signature = hmac_sha2_512_sign(&key, &message).unwrap().to_vec();
    assert_eq!(64, signature.len());
    assert_eq!(true, hmac_sha2_512_verify(&key, &message, &signature).unwrap());
    assert_eq!(false, hmac_sha2_512_verify(&key, b"TamperedMessage", &signature).unwrap());
}

/// Each new HMAC: tag length, round trip, and a tampered message fails.
#[test]
fn hmac_sha2_384_and_sha3_sign_and_verify_test() {
    type Sign = fn(&[u8], &[u8]) -> crate::Result<napi::bindgen_prelude::Buffer>;
    type Verify = fn(&[u8], &[u8], &[u8]) -> crate::Result<bool>;
    let cases: [(Sign, Verify, usize); 4] = [
        (hmac_sha2_384_sign, hmac_sha2_384_verify, 48),
        (hmac_sha3_256_sign, hmac_sha3_256_verify, 32),
        (hmac_sha3_384_sign, hmac_sha3_384_verify, 48),
        (hmac_sha3_512_sign, hmac_sha3_512_verify, 64),
    ];
    let key = b"ThisIsMyKeyForHmac".to_vec();
    let message = b"ThisIsMyMessageToSign".to_vec();
    for (sign, verify, tag_len) in cases {
        let signature = sign(&key, &message).unwrap();
        assert_eq!(tag_len, signature.len());
        assert!(verify(&key, &message, &signature).unwrap());
        assert!(!verify(&key, b"TamperedMessage", &signature).unwrap());
    }
}
