use cas_lib::key_exchange::x25519::X25519SecretPublicKeyResult;
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

#[napi(object, js_name = "CASx25519SecretPublicKeyResult")]
pub struct CASx25519SecretPublicKeyResult {
    pub public_key: Buffer,
    pub secret_key: Buffer,
}

impl From<X25519SecretPublicKeyResult> for CASx25519SecretPublicKeyResult {
    fn from(value: X25519SecretPublicKeyResult) -> Self {
        CASx25519SecretPublicKeyResult {
            public_key: value.public_key.into(),
            secret_key: value.secret_key.into()
        }
    }
}