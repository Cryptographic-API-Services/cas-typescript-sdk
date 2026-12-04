use cas_lib::kdf::cas_hkdf::{CASHkdfSha256, CASHkdfSha512, CASHKDF};
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

#[napi]
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> Buffer {
    <CASHkdfSha256 as CASHKDF>::extract(salt.to_vec(), ikm.to_vec()).into()
}

#[napi]
pub fn hkdf_sha256_expand(prk: &[u8], info: &[u8], length: u32) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASHkdfSha256 as CASHKDF>::expand(prk.to_vec(), info.to_vec(), length as usize))
}

#[napi]
pub fn hkdf_sha256_derive(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    length: u32,
) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASHkdfSha256 as CASHKDF>::derive(salt.to_vec(), ikm.to_vec(), info.to_vec(), length as usize))
}

#[napi]
pub fn hkdf_sha512_extract(salt: &[u8], ikm: &[u8]) -> Buffer {
    <CASHkdfSha512 as CASHKDF>::extract(salt.to_vec(), ikm.to_vec()).into()
}

#[napi]
pub fn hkdf_sha512_expand(prk: &[u8], info: &[u8], length: u32) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASHkdfSha512 as CASHKDF>::expand(prk.to_vec(), info.to_vec(), length as usize))
}

#[napi]
pub fn hkdf_sha512_derive(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    length: u32,
) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASHkdfSha512 as CASHKDF>::derive(salt.to_vec(), ikm.to_vec(), info.to_vec(), length as usize))
}

#[cfg(test)]
use crate::test_util::random_bytes;

// Known answers come from the Wycheproof files in tests/wycheproof-hkdf.spec.ts.
#[test]
fn hkdf_extract_then_expand_matches_derive_test() {
    let salt = random_bytes(64);
    let ikm = random_bytes(96);
    let prk = hkdf_sha512_extract(&salt, &ikm).to_vec();
    assert_eq!(64, prk.len());
    let send = hkdf_sha512_expand(&prk, b"send", 32).unwrap().to_vec();
    let receive = hkdf_sha512_expand(&prk, b"receive", 32).unwrap().to_vec();
    assert_ne!(send, receive);
    assert_eq!(send, hkdf_sha512_derive(&salt, &ikm, b"send", 32).unwrap().to_vec());

    let prk = hkdf_sha256_extract(&salt, &ikm).to_vec();
    assert_eq!(32, prk.len());
    let okm = hkdf_sha256_expand(&prk, b"send", 42).unwrap().to_vec();
    assert_eq!(okm, hkdf_sha256_derive(&salt, &ikm, b"send", 42).unwrap().to_vec());
}

#[test]
fn hkdf_rejects_bad_lengths_and_short_prk_test() {
    let code = |result: crate::Result<napi::bindgen_prelude::Buffer>| result.err().unwrap().status.as_ref().to_string();
    let ikm = random_bytes(32);
    assert_eq!("CAS_INVALID_PARAMETERS", code(hkdf_sha256_expand(&random_bytes(32), &vec![], 0)));
    assert_eq!("CAS_INVALID_PARAMETERS", code(hkdf_sha256_derive(&vec![], &ikm, &vec![], 255 * 32 + 1)));
    assert_eq!("CAS_INVALID_PARAMETERS", code(hkdf_sha512_derive(&vec![], &ikm, &vec![], 255 * 64 + 1)));
    assert_eq!("CAS_INVALID_KEY", code(hkdf_sha512_expand(&random_bytes(63), &vec![], 32)));
    assert_eq!(255 * 64, hkdf_sha512_expand(&random_bytes(64), &vec![], 255 * 64).unwrap().to_vec().len());
}
