use crate::image::{Image, ImageFormat};
use crate::result::WbStegoResult;

const ENCRYPTIONS: &[Option<&str>] = &[
    None,                // 0
    Some("Blowfish"),    // 1
    Some("Twofish"),     // 2
    Some("CAST128"),     // 3
    Some("Rijndael"),    // 4
];

/// Check for wbStego steganography
pub fn check(data: &[u8], image: &Image, max_hidden_size: usize) -> Option<WbStegoResult> {
    if data.len() < 4 {
        return None;
    }

    // Read size (3 bytes little-endian)
    let size1 = u32::from_le_bytes([
        data.get(0).copied().unwrap_or(0),
        data.get(1).copied().unwrap_or(0),
        data.get(2).copied().unwrap_or(0),
        0,
    ]);

    let avail_size = if image.format == ImageFormat::Bmp {
        calc_avail_size(image)
    } else {
        max_hidden_size
    };

    if size1 == 0 || size1 as usize > avail_size {
        return None;
    }

    // Check for too many zeroes (prevent false positive)
    let nzeroes = data[3..].iter().filter(|&&b| b == 0).count();
    if nzeroes > 10 && data.len() - 3 - nzeroes < 4 {
        return None;
    }

    // Try even distribution first
    let size2 = if data.len() >= 6 {
        u32::from_le_bytes([
            data.get(3).copied().unwrap_or(0),
            data.get(4).copied().unwrap_or(0),
            data.get(5).copied().unwrap_or(0),
            0,
        ])
    } else {
        0
    };

    let mut result = None;

    if size2 > 0 && (size2 as usize) < avail_size && data.len() > 6 {
        let spacing = avail_size as f64 / (size2 as f64 + 5.0) - 1.0;
        if spacing > 0.0 {
            let mut error = 0.0f64;
            let mut r = Vec::new();
            for idx in 6..data.len() {
                if error < 1.0 {
                    r.push(data[idx]);
                    error += spacing;
                } else {
                    error -= 1.0;
                }
            }
            if r.len() > 4 {
                let ext = String::from_utf8_lossy(&r[0..3]).to_string();
                let data_part = &r[3..];
                let valid = is_valid_ext(&ext);
                result = Some(WbStegoResult {
                    size: size2,
                    ext: Some(ext),
                    data_preview: preview_data(data_part),
                    even: true,
                    enc: None,
                    mix: false,
                    valid_ext: valid,
                });
            }
        }
    }

    // Try non-even distribution
    if result.is_none() && data.len() >= 6 {
        let ext_bytes = &data[3..6];
        let ext = String::from_utf8_lossy(ext_bytes).to_string();
        let data_part = &data[6..];

        // Check for wbStego 4.x header
        if ext_bytes[0] == 0x00 && ext_bytes[1] == 0xff {
            let hdr_len = ext_bytes[2] as usize;
            let enc = if hdr_len > 0 && data.len() > 6 {
                let enc_byte = data.get(6).copied().unwrap_or(0) as usize;
                if enc_byte < ENCRYPTIONS.len() {
                    ENCRYPTIONS[enc_byte].map(String::from)
                } else {
                    Some(format!("unknown #{}", enc_byte))
                }
            } else {
                None
            };

            result = Some(WbStegoResult {
                size: size1,
                ext: None,
                data_preview: preview_data(data_part),
                even: false,
                enc,
                mix: false,
                valid_ext: false,
            });
        } else if ext_bytes[0] & 0xc0 != 0 {
            // wbStego 2.x/3.x controlbyte
            let cb = ext_bytes[0];
            let mix = cb & 0x40 != 0;
            let enc = if cb & 0x80 != 0 {
                Some("wbStego 2.x/3.x".into())
            } else {
                None
            };

            result = Some(WbStegoResult {
                size: size1,
                ext: None,
                data_preview: preview_data(&data[4..]),
                even: false,
                enc,
                mix,
                valid_ext: false,
            });
        } else {
            let valid = is_valid_ext(&ext);
            result = Some(WbStegoResult {
                size: size1,
                ext: Some(ext),
                data_preview: preview_data(data_part),
                even: false,
                enc: None,
                mix: false,
                valid_ext: valid,
            });
        }
    }

    result
}

fn is_valid_ext(ext: &str) -> bool {
    !ext.is_empty()
        && ext.bytes().all(|b| (0x20..=0x7e).contains(&b))
        && !ext.contains('*')
        && !ext.contains('?')
}

fn preview_data(data: &[u8]) -> String {
    let len = data.len().min(10);
    String::from_utf8_lossy(&data[..len]).to_string()
}

fn calc_avail_size(image: &Image) -> usize {
    if let Some(ref hdr) = image.bmp_header {
        if hdr.bi_compression == 0 {
            match hdr.bi_bit_count {
                24 => hdr.imagedata_size / 8,
                8 => hdr.imagedata_size / 8,
                4 => hdr.imagedata_size / 4,
                _ => 0,
            }
        } else {
            0
        }
    } else {
        0
    }
}
