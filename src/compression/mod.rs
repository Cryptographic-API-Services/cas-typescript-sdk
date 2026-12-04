use napi::bindgen_prelude::Buffer;
use napi_derive::napi;
use cas_lib::compression::zstd;

#[napi]
pub fn ztsd_compress(data: &[u8], level: i32) -> crate::Result<Buffer> {
    crate::map_cas_bytes(zstd::compress(data.to_vec(), level))
}

#[napi]
pub fn ztsd_decompress(data: &[u8]) -> crate::Result<Buffer> {
    crate::map_cas_bytes(zstd::decompress(data.to_vec()))
}

// napi has no `usize`, so the limit arrives as an `i64` and must be positive and
// fit in `usize` (at most 4 GiB - 1 on 32-bit targets).
#[napi]
pub fn ztsd_decompress_with_limit(data: &[u8], max_output_size: i64) -> crate::Result<Buffer> {
    let max_output_size = usize::try_from(max_output_size)
        .ok()
        .filter(|size| *size > 0)
        .ok_or_else(|| {
            napi::Error::new(crate::ErrorCode::GENERIC_FAILURE, "Max output size must be a positive integer.")
        })?;
    crate::map_cas_bytes(zstd::decompress_with_limit(data.to_vec(), max_output_size))
}

#[cfg(test)]
const MIB: usize = 1024 * 1024;

#[test]
fn ztsd_compress_decompress_test() {
    let data = b"This is some data to compress and decompress using ZTSD.".to_vec();
    let compressed = ztsd_compress(&data, 10).unwrap().to_vec();
    assert_eq!(data, ztsd_decompress(&compressed).unwrap().to_vec());
    assert_eq!(data, ztsd_decompress_with_limit(&compressed, data.len() as i64).unwrap().to_vec());
}

#[test]
fn ztsd_decompress_default_limit_test() {
    let data = vec![0u8; 65 * MIB];
    let compressed = ztsd_compress(&data, 3).unwrap().to_vec();
    assert!(compressed.len() < MIB);
    let err = ztsd_decompress(&compressed).err().unwrap();
    assert_eq!("decompressed output exceeds the size limit", err.reason);
    assert_eq!(data, ztsd_decompress_with_limit(&compressed, (70 * MIB) as i64).unwrap().to_vec());
}

#[test]
fn ztsd_decompress_with_limit_below_output_test() {
    let data = vec![0u8; 1024];
    let compressed = ztsd_compress(&data, 3).unwrap().to_vec();
    let err = ztsd_decompress_with_limit(&compressed, 1023).err().unwrap();
    assert_eq!("decompressed output exceeds the size limit", err.reason);
    assert!(ztsd_decompress_with_limit(&compressed, 1024).is_ok());
}

#[test]
fn ztsd_decompress_with_limit_rejects_non_positive_limit_test() {
    let compressed = ztsd_compress(&vec![0u8; 16], 3).unwrap().to_vec();
    assert!(ztsd_decompress_with_limit(&compressed, 0).is_err());
    assert!(ztsd_decompress_with_limit(&compressed, -1).is_err());
}
