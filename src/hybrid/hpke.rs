use crate::hybrid::types::{HpkeEncryptResult, HpkeKeyResult};
use cas_lib::hybrid::{cas_hybrid::CASHybrid, hpke::CASHPKE};
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

#[napi]
pub fn hpke_generate_keypair() -> HpkeKeyResult {
    let (secret_key, public_key, info_str) = <CASHPKE as CASHybrid>::generate_key_pair();
    HpkeKeyResult {
        public_key: public_key.into(),
        secret_key: secret_key.into(),
        info_str: info_str.into(),
    }
}

#[napi]
pub fn generate_info_str() -> Buffer {
    <CASHPKE as CASHybrid>::generate_info_str().into()
}

#[napi]
pub fn hpke_encrypt(
    plaintext: &[u8],
    public_key: &[u8],
    info_str: &[u8],
    aad: &[u8],
) -> crate::Result<HpkeEncryptResult> {
    let encrypt_result: (Vec<u8>, Vec<u8>, Vec<u8>) =
        crate::map_cas_err(<CASHPKE as CASHybrid>::encrypt(plaintext.to_vec(), public_key.to_vec(), info_str.to_vec(), aad.to_vec()))?;
    Ok(HpkeEncryptResult {
        tag: encrypt_result.2.into(),
        ciphertext: encrypt_result.1.into(),
        encapsulated_key: encrypt_result.0.into(),
    })
}

#[napi]
pub fn hpke_decrypt(
    ciphertext: &[u8],
    private_key: &[u8],
    encapped_key: &[u8],
    tag: &[u8],
    info_str: &[u8],
    aad: &[u8],
) -> crate::Result<Buffer> {
    crate::map_cas_bytes(<CASHPKE as CASHybrid>::decrypt(ciphertext.to_vec(), private_key.to_vec(), encapped_key.to_vec(), tag.to_vec(), info_str.to_vec(), aad.to_vec()))
}

#[test]
pub fn hpke_encrypt_decrypt_test() {
    let hpke_keypair = hpke_generate_keypair();
    let plaintext = "This is a secret message".as_bytes().to_vec();
    let encrypt_result = hpke_encrypt(
        &plaintext,
        &hpke_keypair.public_key,
        &hpke_keypair.info_str,
        &vec![]).unwrap();
    let decrypted_plaintext = hpke_decrypt(
        &encrypt_result.ciphertext,
        &hpke_keypair.secret_key,
        &encrypt_result.encapsulated_key,
        &encrypt_result.tag,
        &hpke_keypair.info_str,
        &vec![]).unwrap().to_vec();
    assert_eq!(plaintext, decrypted_plaintext);
}

#[test]
pub fn hpke_encrypt_decrypt_with_aad_test() {
    let hpke_keypair = hpke_generate_keypair();
    let plaintext = "This is a secret message".as_bytes().to_vec();
    let aad = "header".as_bytes().to_vec();
    let encrypt_result = hpke_encrypt(
        &plaintext,
        &hpke_keypair.public_key,
        &hpke_keypair.info_str,
        &aad).unwrap();
    let decrypt = |aad: Vec<u8>| hpke_decrypt(
        &encrypt_result.ciphertext,
        &hpke_keypair.secret_key,
        &encrypt_result.encapsulated_key,
        &encrypt_result.tag,
        &hpke_keypair.info_str,
        &aad);
    assert_eq!(plaintext[..], decrypt(aad).unwrap()[..]);
    assert!(decrypt("other header".as_bytes().to_vec()).is_err());
    assert!(decrypt(vec![]).is_err());
}

#[test]
pub fn hpke_info_longer_than_65530_bytes_is_invalid_input_test() {
    let hpke_keypair = hpke_generate_keypair();
    let plaintext = "This is a secret message".as_bytes().to_vec();
    let longest_info = vec![0x61; 65_530];
    let encrypt_result = hpke_encrypt(
        &plaintext,
        &hpke_keypair.public_key,
        &longest_info,
        &vec![]).unwrap();
    let decrypt = |info: Vec<u8>| hpke_decrypt(
        &encrypt_result.ciphertext,
        &hpke_keypair.secret_key,
        &encrypt_result.encapsulated_key,
        &encrypt_result.tag,
        &info,
        &vec![]);
    assert_eq!(plaintext[..], decrypt(longest_info).unwrap()[..]);

    let too_long_info = vec![0x61; 65_531];
    let encrypt_err = hpke_encrypt(&plaintext, &hpke_keypair.public_key, &too_long_info, &vec![])
        .err()
        .unwrap();
    assert_eq!("CAS_INVALID_INPUT", encrypt_err.status.as_ref());
    assert_eq!("CAS_INVALID_INPUT", decrypt(too_long_info).err().unwrap().status.as_ref());
}

#[test]
pub fn generate_info_str_test() {
    let info_str = generate_info_str().to_vec();
    assert_eq!(false, info_str.is_empty());
}
