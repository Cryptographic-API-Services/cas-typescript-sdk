use cas_lib::key_exchange::{cas_key_exchange::CASKeyExchange, x25519::X25519};
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

use super::types::CASx25519SecretPublicKeyResult;


#[napi]
pub fn x25519_generate_secret_and_public_key() -> CASx25519SecretPublicKeyResult {
    return <X25519 as CASKeyExchange>::generate_secret_and_public_key().into();
}

#[napi]
pub fn x25519_diffie_hellman(my_secret_key: &[u8], users_public_key: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<X25519 as CASKeyExchange>::diffie_hellman(my_secret_key.to_vec(), users_public_key.to_vec()))
}

#[test]
pub fn x25519_diffie_hellman_test() {
    let alice = x25519_generate_secret_and_public_key();
    let bob = x25519_generate_secret_and_public_key();

    let alice_shared_secret = x25519_diffie_hellman(&alice.secret_key, &bob.public_key).unwrap().to_vec();
    let bob_shared_secret = x25519_diffie_hellman(&bob.secret_key, &alice.public_key).unwrap().to_vec();
    assert_eq!(true, alice_shared_secret.eq(&bob_shared_secret));
}

#[test]
pub fn x25519_diffie_hellman_rejects_low_order_public_key_test() {
    let alice = x25519_generate_secret_and_public_key();
    let mut order_one_point = vec![0u8; 32];
    order_one_point[0] = 1;
    assert!(x25519_diffie_hellman(&alice.secret_key, &vec![0u8; 32]).is_err());
    assert!(x25519_diffie_hellman(&alice.secret_key, &order_one_point).is_err());
}
