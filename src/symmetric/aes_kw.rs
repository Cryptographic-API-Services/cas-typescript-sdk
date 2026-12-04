use cas_lib::symmetric::{aes_kw::{CASAES128KW, CASAES256KW}, cas_symmetric_encryption::{CASAES128KeyWrap, CASAES256KeyWrap}};
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

#[napi]
pub fn aes128_kw_generate_kek() -> Buffer {
    <CASAES128KW as CASAES128KeyWrap>::generate_kek().into()
}

#[napi]
pub fn aes256_kw_generate_kek() -> Buffer {
    <CASAES256KW as CASAES256KeyWrap>::generate_kek().into()
}

#[napi]
pub fn aes128_kw_wrap_key(kek: &[u8], key_to_wrap: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES128KW as CASAES128KeyWrap>::wrap_key(kek.to_vec(), key_to_wrap.to_vec()))
}

#[napi]
pub fn aes128_kw_unwrap_key(kek: &[u8], wrapped_key: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES128KW as CASAES128KeyWrap>::unwrap_key(kek.to_vec(), wrapped_key.to_vec()))
}

#[napi]
pub fn aes128_kw_wrap_key_with_padding(kek: &[u8], key_to_wrap: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES128KW as CASAES128KeyWrap>::wrap_key_with_padding(kek.to_vec(), key_to_wrap.to_vec()))
}

#[napi]
pub fn aes128_kw_unwrap_key_with_padding(kek: &[u8], wrapped_key: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES128KW as CASAES128KeyWrap>::unwrap_key_with_padding(kek.to_vec(), wrapped_key.to_vec()))
}

#[napi]
pub fn aes256_kw_wrap_key(kek: &[u8], key_to_wrap: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES256KW as CASAES256KeyWrap>::wrap_key(kek.to_vec(), key_to_wrap.to_vec()))
}

#[napi]
pub fn aes256_kw_unwrap_key(kek: &[u8], wrapped_key: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES256KW as CASAES256KeyWrap>::unwrap_key(kek.to_vec(), wrapped_key.to_vec()))
}

#[napi]
pub fn aes256_kw_wrap_key_with_padding(kek: &[u8], key_to_wrap: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES256KW as CASAES256KeyWrap>::wrap_key_with_padding(kek.to_vec(), key_to_wrap.to_vec()))
}

#[napi]
pub fn aes256_kw_unwrap_key_with_padding(kek: &[u8], wrapped_key: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASAES256KW as CASAES256KeyWrap>::unwrap_key_with_padding(kek.to_vec(), wrapped_key.to_vec()))
}

#[test]
fn aes_kw_generate_kek_lengths_test() {
    assert_eq!(aes128_kw_generate_kek().to_vec().len(), 16);
    assert_eq!(aes256_kw_generate_kek().to_vec().len(), 32);
}

#[test]
fn aes128_kw_wrap_unwrap_test() {
    let kek = aes128_kw_generate_kek().to_vec();
    let key = crate::symmetric::aes::aes128_key().to_vec();
    let wrapped = aes128_kw_wrap_key(&kek, &key).unwrap().to_vec();
    assert_eq!(wrapped.len(), key.len() + 8);
    assert_eq!(aes128_kw_unwrap_key(&kek, &wrapped).unwrap().to_vec(), key);
}

#[test]
fn aes256_kw_wrap_unwrap_test() {
    let kek = aes256_kw_generate_kek().to_vec();
    let key = crate::symmetric::aes::aes256_key().to_vec();
    let wrapped = aes256_kw_wrap_key(&kek, &key).unwrap().to_vec();
    assert_eq!(wrapped.len(), key.len() + 8);
    assert_eq!(aes256_kw_unwrap_key(&kek, &wrapped).unwrap().to_vec(), key);
}

#[test]
fn aes_kwp_wrap_unwrap_any_length_test() {
    let kek128 = aes128_kw_generate_kek().to_vec();
    let kek256 = aes256_kw_generate_kek().to_vec();
    let key = crate::symmetric::aes::aes256_key().to_vec();
    for len in [1, 7, 8, 9, 20, 32] {
        let data = key[..len].to_vec();
        let wrapped128 = aes128_kw_wrap_key_with_padding(&kek128, &data).unwrap().to_vec();
        assert_eq!(wrapped128.len() % 8, 0);
        assert_eq!(aes128_kw_unwrap_key_with_padding(&kek128, &wrapped128).unwrap().to_vec(), data);
        let wrapped256 = aes256_kw_wrap_key_with_padding(&kek256, &data).unwrap().to_vec();
        assert_eq!(aes256_kw_unwrap_key_with_padding(&kek256, &wrapped256).unwrap().to_vec(), data);
    }
}

#[test]
fn aes_kw_unwrap_tampered_fails_test() {
    let kek = aes256_kw_generate_kek().to_vec();
    let key = crate::symmetric::aes::aes256_key().to_vec();
    let mut wrapped = aes256_kw_wrap_key(&kek, &key).unwrap().to_vec();
    wrapped[0] ^= 0xff;
    let err = aes256_kw_unwrap_key(&kek, &wrapped).err().unwrap();
    assert_eq!("CAS_DECRYPTION_FAILED", err.status.as_ref());

    let mut wrapped_padded = aes256_kw_wrap_key_with_padding(&kek, &key[..20]).unwrap().to_vec();
    let last = wrapped_padded.len() - 1;
    wrapped_padded[last] ^= 0x01;
    assert!(aes256_kw_unwrap_key_with_padding(&kek, &wrapped_padded).is_err());
}

#[test]
fn aes_kw_rejects_bad_input_test() {
    let kek128 = aes128_kw_generate_kek().to_vec();
    let kek256 = aes256_kw_generate_kek().to_vec();
    let key = crate::symmetric::aes::aes256_key().to_vec();

    let err = aes128_kw_wrap_key(&kek128, &key[..20]).err().unwrap();
    assert_eq!("CAS_INVALID_INPUT", err.status.as_ref());
    assert!(aes256_kw_wrap_key(&kek256, &key[..8]).is_err());
    assert!(aes128_kw_wrap_key_with_padding(&kek128, &Vec::new()).is_err());

    let err = aes128_kw_wrap_key(&kek256, &key[..16]).err().unwrap();
    assert_eq!("CAS_INVALID_KEY", err.status.as_ref());
    assert!(aes128_kw_unwrap_key(&kek128, &vec![0u8; 20]).is_err());
}
