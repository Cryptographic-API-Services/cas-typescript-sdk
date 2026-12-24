use cas_lib::pqc::cas_pqc::SlhDsaKeyPair;
use cas_lib::pqc::cas_slh_dsa::{CASSlhDsa, CASSlhDsaShake128f};
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

#[napi(object, js_name = "CASSlhDsaKeyPairResult")]
pub struct CASSlhDsaKeyPairResult {
    pub signing_key: Buffer,
    pub verification_key: Buffer,
}

impl From<SlhDsaKeyPair> for CASSlhDsaKeyPairResult {
    fn from(result: SlhDsaKeyPair) -> Self {
        CASSlhDsaKeyPairResult {
            signing_key: result.signing_key.into(),
            verification_key: result.verification_key.into(),
        }
    }
}

#[napi]
pub fn slh_dsa_generate_key_pair() -> CASSlhDsaKeyPairResult {
    return CASSlhDsaShake128f::generate_signing_and_verification_key().into();
}

#[napi]
pub fn slh_dsa_sign(message: &[u8], signing_key: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(CASSlhDsaShake128f::sign_message(message.to_vec(), signing_key.to_vec()))
}

#[napi]
pub fn slh_dsa_verify(message: &[u8], signature: &[u8], verification_key: &[u8]) -> crate::Result<bool> {
    crate::map_cas_err(CASSlhDsaShake128f::verify_signature(message.to_vec(), signature.to_vec(), verification_key.to_vec()))
}

#[test]
fn slh_dsa_sign_verify_test() {
    let key_pair = slh_dsa_generate_key_pair();
    let message = b"NotMyDataToSign".to_vec();
    let signature = slh_dsa_sign(&message, &key_pair.signing_key).unwrap().to_vec();
    let verified = slh_dsa_verify(&message, &signature, &key_pair.verification_key).unwrap();
    assert_eq!(true, verified);
}

#[test]
fn slh_dsa_verify_tampered_message_fails_test() {
    let key_pair = slh_dsa_generate_key_pair();
    let message = b"NotMyDataToSign".to_vec();
    let signature = slh_dsa_sign(&message, &key_pair.signing_key).unwrap().to_vec();
    let tampered_message = b"NotMyDataToSign2".to_vec();
    let verified = slh_dsa_verify(&tampered_message, &signature, &key_pair.verification_key).unwrap();
    assert_eq!(false, verified);
}

#[test]
fn slh_dsa_rejects_bad_key_lengths_test() {
    let key_pair = slh_dsa_generate_key_pair();
    let message = b"NotMyDataToSign".to_vec();
    assert!(slh_dsa_sign(&message, &vec![0u8; 10]).is_err());
    let signature = slh_dsa_sign(&message, &key_pair.signing_key).unwrap().to_vec();
    assert!(slh_dsa_verify(&message, &signature, &vec![0u8; 10]).is_err());
}
