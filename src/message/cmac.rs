use cas_lib::message::{
    cas_cmac::{CMACAES128, CMACAES256},
    cmac::CASCMAC,
};
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

#[napi]
pub fn cmac_aes128_sign(key: &[u8], message: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CMACAES128 as CASCMAC>::sign(key.to_vec(), message.to_vec()))
}

#[napi]
pub fn cmac_aes128_verify(key: &[u8], message: &[u8], signature: &[u8]) -> crate::Result<bool> {
    crate::map_cas_err(<CMACAES128 as CASCMAC>::verify(key.to_vec(), message.to_vec(), signature.to_vec()))
}

#[napi]
pub fn cmac_aes256_sign(key: &[u8], message: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CMACAES256 as CASCMAC>::sign(key.to_vec(), message.to_vec()))
}

#[napi]
pub fn cmac_aes256_verify(key: &[u8], message: &[u8], signature: &[u8]) -> crate::Result<bool> {
    crate::map_cas_err(<CMACAES256 as CASCMAC>::verify(key.to_vec(), message.to_vec(), signature.to_vec()))
}

#[cfg(test)]
fn hex(value: &str) -> Vec<u8> {
    (0..value.len()).step_by(2).map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap()).collect()
}

/// NIST SP 800-38B Appendix D.1, Example 2 (also RFC 4493 Example 2).
#[test]
fn cmac_aes128_sp800_38b_example_test() {
    let key = hex("2b7e151628aed2a6abf7158809cf4f3c");
    let message = hex("6bc1bee22e409f96e93d7e117393172a");
    let tag = cmac_aes128_sign(&key, &message).unwrap().to_vec();
    assert_eq!(hex("070a16b46b4d4144f79bdd9dd04a287c"), tag);
    assert!(cmac_aes128_verify(&key, &message, &tag).unwrap());
    assert!(!cmac_aes128_verify(&key, b"tampered", &tag).unwrap());
    assert!(!cmac_aes128_verify(&key, &hex("6bc1bee22e409f96e93d7e117393172a"), &tag[..8]).unwrap());
}

/// NIST SP 800-38B Appendix D.3, Example 10.
#[test]
fn cmac_aes256_sp800_38b_example_test() {
    let key = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
    let message = hex("6bc1bee22e409f96e93d7e117393172a");
    let tag = cmac_aes256_sign(&key, &message).unwrap().to_vec();
    assert_eq!(hex("28a7023f452e8f82bd4bf28d8c37c35c"), tag);
    assert!(cmac_aes256_verify(&key, &message, &tag).unwrap());
    assert!(!cmac_aes256_verify(&key, b"tampered", &tag).unwrap());
}

#[test]
fn cmac_rejects_wrong_key_length_test() {
    let code = |result: crate::Result<napi::bindgen_prelude::Buffer>| result.err().unwrap().status.as_ref().to_string();
    assert_eq!("CAS_INVALID_KEY", code(cmac_aes128_sign(&vec![0u8; 32], b"m")));
    assert_eq!("CAS_INVALID_KEY", code(cmac_aes256_sign(&vec![0u8; 16], b"m")));
    let err = cmac_aes128_verify(&vec![0u8; 24], b"m", &vec![0u8; 16]).unwrap_err();
    assert_eq!("CAS_INVALID_KEY", err.status.as_ref());
}
