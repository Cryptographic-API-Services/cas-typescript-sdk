use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

#[napi(object, js_name = "HpkeKeyResult")]
pub struct HpkeKeyResult {
    pub public_key: Buffer,
    pub secret_key: Buffer,
    pub info_str: Buffer
}

#[napi(object, js_name = "HpkeEncryptResult")]
pub struct HpkeEncryptResult {
    pub tag: Buffer,
    pub ciphertext: Buffer,
    pub encapsulated_key: Buffer,
}