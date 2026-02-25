use crate::image::Image;

/// Check scanline extra data - bits that are not part of the significant image data
pub fn check_image(image: &Image) -> Option<Vec<u8>> {
    if image.scanlines.is_empty() {
        return None;
    }

    let sl = &image.scanlines[0];
    let significant_bits = sl.width * sl.bpp;
    let total_bits = sl.size() as u32 * 8;
    // NOTE: In Rust, scanlines from the `png` crate do NOT include the filter byte,
    // so we do NOT subtract 8 bits (unlike Ruby's ZPNG which includes it).

    if total_bits <= significant_bits {
        return None;
    }

    let nbits = total_bits - significant_bits;
    if nbits == 0 {
        return None;
    }

    let mut data = Vec::new();
    let scanlines: Vec<&crate::image::Scanline> = if image.format == crate::image::ImageFormat::Bmp {
        image.scanlines.iter().rev().collect()
    } else {
        image.scanlines.iter().collect()
    };

    if nbits % 8 == 0 {
        // Whole bytes
        let nbytes = (nbits / 8) as usize;
        for sl in &scanlines {
            let len = sl.decoded_bytes.len();
            if nbytes <= len {
                data.extend_from_slice(&sl.decoded_bytes[len - nbytes..]);
            }
        }
    } else {
        // Extract individual bits
        let nbytes_ceil = ((nbits as f64) / 8.0).ceil() as usize;
        let mask = (1u64 << nbits) - 1;
        let mut bit_accum: Vec<u8> = Vec::new();

        for sl in &scanlines {
            let len = sl.decoded_bytes.len();
            if nbytes_ceil > len { continue; }
            let bytes = &sl.decoded_bytes[len - nbytes_ceil..];

            let mut value: u64 = 0;
            for &b in bytes {
                value = (value << 8) | b as u64;
            }
            value &= mask;

            // Extract bits (LSB first, then reverse)
            let mut bits_vec: Vec<u8> = Vec::new();
            for i in 0..nbits {
                bits_vec.push(((value >> i) & 1) as u8);
            }
            bits_vec.reverse();
            bit_accum.extend(bits_vec);

            while bit_accum.len() >= 8 {
                let mut byte = 0u8;
                for i in 0..8 {
                    byte |= bit_accum.remove(0) << (7 - i);
                }
                data.push(byte);
            }
        }
    }

    // Check if it's all zeroes
    if data.iter().all(|&b| b == 0) {
        return None;
    }

    Some(data)
}
