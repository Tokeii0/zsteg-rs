use crate::result::ZlibResult;
use flate2::read::ZlibDecoder;
use std::io::Read;

const MIN_UNPACKED_SIZE: usize = 4;

/// Try to find and decompress zlib data
pub fn check_data(data: &[u8]) -> Option<ZlibResult> {
    // Look for zlib header: 0x78 followed by 0x9c, 0xda, or 0x01
    let idx = find_zlib_header(data)?;

    let compressed = &data[idx..];
    let mut decoder = ZlibDecoder::new(compressed);
    let mut decompressed = Vec::new();

    match decoder.read_to_end(&mut decompressed) {
        Ok(_) => {
            if decompressed.len() >= MIN_UNPACKED_SIZE {
                Some(ZlibResult {
                    data: decompressed,
                    offset: idx,
                })
            } else {
                None
            }
        }
        Err(e) => {
            // BufError = tried to decompress but got EOF (need more data)
            if !decompressed.is_empty() && decompressed.len() >= MIN_UNPACKED_SIZE {
                Some(ZlibResult {
                    data: decompressed,
                    offset: idx,
                })
            } else {
                // Check if it's a data error vs buffer error
                let err_str = e.to_string();
                if err_str.contains("buffer") {
                    // Buffer error - return what we have
                    if !decompressed.is_empty() {
                        Some(ZlibResult {
                            data: decompressed,
                            offset: idx,
                        })
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
        }
    }
}

fn find_zlib_header(data: &[u8]) -> Option<usize> {
    for i in 0..data.len().saturating_sub(1) {
        if data[i] == 0x78 && matches!(data[i + 1], 0x9c | 0xda | 0x01) {
            return Some(i);
        }
    }
    None
}
