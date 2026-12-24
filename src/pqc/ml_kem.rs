use cas_lib::pqc::cas_pqc::{MlKemEncapResult, MlKemKeyPair};
use cas_lib::pqc::cas_ml_kem::{CASMlKem, CASMlKem1024};
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

#[napi(object, js_name = "CASMlKemKeyPairResult")]
pub struct CASMlKemKeyPairResult {
    pub secret_key: Buffer,
    pub public_key: Buffer,
}

impl From<MlKemKeyPair> for CASMlKemKeyPairResult {
    fn from(result: MlKemKeyPair) -> Self {
        CASMlKemKeyPairResult {
            secret_key: result.secret_key.into(),
            public_key: result.public_key.into(),
        }
    }
}

#[napi(object, js_name = "CASMlKemEncapResult")]
pub struct CASMlKemEncapResult {
    pub ciphertext: Buffer,
    pub shared_secret: Buffer,
}

impl From<MlKemEncapResult> for CASMlKemEncapResult {
    fn from(result: MlKemEncapResult) -> Self {
        CASMlKemEncapResult {
            ciphertext: result.ciphertext.into(),
            shared_secret: result.shared_secret.into(),
        }
    }
}

#[napi]
pub fn ml_kem1024_generate_key_pair() -> CASMlKemKeyPairResult {
    return CASMlKem1024::generate_key_pair().into();
}

#[napi]
pub fn ml_kem1024_encapsulate(public_key: &[u8]) -> crate::Result<CASMlKemEncapResult> {
    Ok(crate::map_cas_err(CASMlKem1024::encapsulate(public_key.to_vec()))?.into())
}

#[napi]
pub fn ml_kem1024_decapsulate(secret_key: &[u8], ciphertext: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(CASMlKem1024::decapsulate(secret_key.to_vec(), ciphertext.to_vec()))
}

#[test]
fn ml_kem1024_encapsulate_decapsulate_test() {
    let key_pair = ml_kem1024_generate_key_pair();
    let encap = ml_kem1024_encapsulate(&key_pair.public_key).unwrap();
    let shared_secret = ml_kem1024_decapsulate(&key_pair.secret_key, &encap.ciphertext).unwrap().to_vec();
    assert_eq!(shared_secret[..], encap.shared_secret[..]);
}

#[test]
fn ml_kem1024_rejects_bad_lengths_test() {
    let key_pair = ml_kem1024_generate_key_pair();
    assert!(ml_kem1024_encapsulate(&vec![0u8; 10]).is_err());
    assert!(ml_kem1024_decapsulate(&key_pair.secret_key, &vec![0u8; 10]).is_err());
}
