use super::*;
use byteorder::{LittleEndian, ReadBytesExt};
use std::io::Cursor;

pub fn load_bmp(data: &[u8]) -> Result<Image, String> {
    if data.len() < 54 {
        return Err("BMP file too small".into());
    }

    if &data[0..2] != b"BM" {
        return Err("Not a BMP file".into());
    }

    let mut cursor = Cursor::new(data);

    // BITMAPFILEHEADER
    cursor.set_position(2);
    let _file_size = cursor.read_u32::<LittleEndian>().map_err(|e| e.to_string())?;
    let _reserved1 = cursor.read_u16::<LittleEndian>().map_err(|e| e.to_string())?;
    let _reserved2 = cursor.read_u16::<LittleEndian>().map_err(|e| e.to_string())?;
    let data_offset = cursor.read_u32::<LittleEndian>().map_err(|e| e.to_string())? as usize;

    // BITMAPINFOHEADER
    let header_size = cursor.read_u32::<LittleEndian>().map_err(|e| e.to_string())?;
    let width = cursor.read_i32::<LittleEndian>().map_err(|e| e.to_string())? as u32;
    let height_raw = cursor.read_i32::<LittleEndian>().map_err(|e| e.to_string())?;
    let top_down = height_raw < 0;
    let height = height_raw.unsigned_abs();
    let _planes = cursor.read_u16::<LittleEndian>().map_err(|e| e.to_string())?;
    let bit_count = cursor.read_u16::<LittleEndian>().map_err(|e| e.to_string())?;
    let compression = cursor.read_u32::<LittleEndian>().map_err(|e| e.to_string())?;
    let image_size = cursor.read_u32::<LittleEndian>().map_err(|e| e.to_string())? as usize;

    if compression != 0 {
        return Err(format!("Compressed BMP not supported (compression={})", compression));
    }

    // Read palette if needed
    let palette: Vec<Color> = if bit_count <= 8 {
        let num_colors = if header_size >= 36 {
            cursor.set_position(46);
            let n = cursor.read_u32::<LittleEndian>().map_err(|e| e.to_string())?;
            if n == 0 { 1u32 << bit_count } else { n }
        } else {
            1u32 << bit_count
        };

        cursor.set_position(14 + header_size as u64);
        let mut pal = Vec::with_capacity(num_colors as usize);
        for _ in 0..num_colors {
            let b = cursor.read_u8().unwrap_or(0);
            let g = cursor.read_u8().unwrap_or(0);
            let r = cursor.read_u8().unwrap_or(0);
            let _reserved = cursor.read_u8().unwrap_or(0);
            pal.push(Color::new(r, g, b, 255));
        }
        pal
    } else {
        Vec::new()
    };

    let bpp = bit_count as u32;
    // Row stride: each row padded to 4-byte boundary
    let row_bytes = ((width as usize * bit_count as usize + 31) / 32) * 4;

    let imagedata_start = data_offset;
    let total_image_size = if image_size > 0 { image_size } else { row_bytes * height as usize };

    let imagedata = if imagedata_start + total_image_size <= data.len() {
        data[imagedata_start..imagedata_start + total_image_size].to_vec()
    } else {
        data[imagedata_start..].to_vec()
    };

    // Decode pixels and scanlines
    let mut pixels = vec![Color::new(0, 0, 0, 255); (width * height) as usize];
    let mut scanlines = Vec::with_capacity(height as usize);

    for row in 0..height {
        // BMP stores rows bottom-to-top (unless top_down)
        let src_row = if top_down { row } else { height - 1 - row } as usize;
        let row_start = imagedata_start + src_row * row_bytes;
        let row_end = row_start + row_bytes;

        let row_data = if row_end <= data.len() {
            data[row_start..row_end].to_vec()
        } else {
            let mut d = vec![0u8; row_bytes];
            let available = data.len().saturating_sub(row_start);
            if available > 0 {
                d[..available].copy_from_slice(&data[row_start..row_start + available]);
            }
            d
        };

        scanlines.push(Scanline {
            decoded_bytes: row_data.clone(),
            width,
            bpp,
            filter_byte: None,
        });

        for x in 0..width {
            let pixel_idx = (row * width + x) as usize;
            let color = match bit_count {
                1 => {
                    let byte_idx = x as usize / 8;
                    let bit_idx = 7 - (x as usize % 8);
                    let bit = if byte_idx < row_data.len() {
                        (row_data[byte_idx] >> bit_idx) & 1
                    } else { 0 };
                    if (bit as usize) < palette.len() { palette[bit as usize] } else { Color::new(0, 0, 0, 255) }
                }
                4 => {
                    let byte_idx = x as usize / 2;
                    let nibble = if byte_idx < row_data.len() {
                        if x % 2 == 0 { (row_data[byte_idx] >> 4) & 0xF }
                        else { row_data[byte_idx] & 0xF }
                    } else { 0 };
                    if (nibble as usize) < palette.len() { palette[nibble as usize] } else { Color::new(0, 0, 0, 255) }
                }
                8 => {
                    let idx = x as usize;
                    let ci = if idx < row_data.len() { row_data[idx] } else { 0 };
                    if (ci as usize) < palette.len() { palette[ci as usize] } else { Color::new(0, 0, 0, 255) }
                }
                24 => {
                    let idx = x as usize * 3;
                    let b = if idx < row_data.len() { row_data[idx] } else { 0 };
                    let g = if idx + 1 < row_data.len() { row_data[idx + 1] } else { 0 };
                    let r = if idx + 2 < row_data.len() { row_data[idx + 2] } else { 0 };
                    Color::new(r, g, b, 255)
                }
                32 => {
                    let idx = x as usize * 4;
                    let b = if idx < row_data.len() { row_data[idx] } else { 0 };
                    let g = if idx + 1 < row_data.len() { row_data[idx + 1] } else { 0 };
                    let r = if idx + 2 < row_data.len() { row_data[idx + 2] } else { 0 };
                    let a = if idx + 3 < row_data.len() { row_data[idx + 3] } else { 255 };
                    Color::new(r, g, b, a)
                }
                _ => Color::new(0, 0, 0, 255),
            };
            pixels[pixel_idx] = color;
        }
    }

    let alpha_used = pixels.iter().any(|c| c.a != 255);

    // Check for extra data after pixel data
    let mut extradata = Vec::new();
    let total_end = imagedata_start + total_image_size;
    if total_end < data.len() {
        extradata.push(data[total_end..].to_vec());
    }

    Ok(Image {
        format: ImageFormat::Bmp,
        width,
        height,
        pixels,
        scanlines,
        imagedata: imagedata.clone(),
        raw_idat_data: imagedata,
        extradata,
        chunks: Vec::new(),
        metadata: Vec::new(),
        alpha_used,
        bmp_header: Some(BmpHeader {
            bi_compression: compression,
            bi_bit_count: bit_count,
            imagedata_size: total_image_size,
        }),
    })
}
