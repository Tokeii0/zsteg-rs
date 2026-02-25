use crate::image::Image;
use crate::result::SteganographyPngResult;

const URL: &str = "https://github.com/pedrooaugusto/steganography-png";

/// Check for steganography-png format
/// The secret metadata is stored in the last bytes of the last scanline:
///   17 107 [bitloss] [secret size - 4 bytes] [secret type] [secret type length]
pub fn check_image(image: &Image) -> Option<SteganographyPngResult> {
    if image.scanlines.is_empty() {
        return None;
    }

    let ls = image.scanlines.last()?;
    let data = &ls.decoded_bytes;
    if data.is_empty() {
        return None;
    }

    let secret_type_length = *data.last()? as usize;
    if secret_type_length == 0 || secret_type_length > data.len().saturating_sub(8) {
        return None;
    }

    // Read from: data[-secret_type_length-8 .. -2]
    let start = data.len() - secret_type_length - 8;
    let end = data.len() - 1; // -1 because last byte is the length itself

    if start >= end || end > data.len() {
        return None;
    }

    let segment = &data[start..end];
    if segment.len() < 8 {
        return None;
    }

    // Parse: magic(2 bytes) + bitloss(1 byte) + secret_size(4 bytes) + secret_type(rest)
    let magic = u16::from_be_bytes([segment[0], segment[1]]);
    let bitloss = segment[2];
    let secret_size = u32::from_be_bytes([segment[3], segment[4], segment[5], segment[6]]);
    let secret_type = String::from_utf8_lossy(&segment[7..]).to_string();

    // Validate
    if magic != 0x116b || !(1..=8).contains(&bitloss) {
        return None;
    }

    Some(SteganographyPngResult {
        bitloss,
        secret_size,
        secret_type,
        url: URL.to_string(),
    })
}
