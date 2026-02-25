use super::*;

pub fn load_png(data: &[u8]) -> Result<Image, String> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(data));
    // Expand palette, strip 16-bit to 8-bit, expand grayscale to 8 bits
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().map_err(|e| format!("PNG decode error: {}", e))?;

    let info = reader.info().clone();
    let width = info.width;
    let height = info.height;

    // Read all pixel data
    let mut buf = vec![0u8; reader.output_buffer_size()];
    let output_info = reader.next_frame(&mut buf).map_err(|e| format!("PNG frame error: {}", e))?;
    buf.truncate(output_info.buffer_size());

    // Use OUTPUT color type and bit depth (after transformations like palette expansion)
    let out_color_type = output_info.color_type;
    let out_bit_depth = output_info.bit_depth;

    // Parse pixels using the actual output format
    let (pixels, alpha_used) = decode_pixels(&buf, width, height, out_color_type, out_bit_depth);

    // Build scanlines from the output buffer
    let bytes_per_pixel = match out_color_type {
        png::ColorType::Grayscale => 1,
        png::ColorType::GrayscaleAlpha => 2,
        png::ColorType::Rgb => 3,
        png::ColorType::Rgba => 4,
        png::ColorType::Indexed => 1, // shouldn't happen after expansion
    };

    let bpp = (bytes_per_pixel * out_bit_depth as u32) as u32;
    let stride = ((width * bpp + 7) / 8) as usize;

    let mut scanlines = Vec::new();
    for y in 0..height {
        let start = y as usize * stride;
        let end = start + stride;
        let sl_data = if end <= buf.len() {
            buf[start..end].to_vec()
        } else {
            vec![0u8; stride]
        };
        scanlines.push(Scanline {
            decoded_bytes: sl_data,
            width,
            bpp,
            filter_byte: None,
        });
    }

    // Collect imagedata - the decoded pixel buffer (kept for reference)\n    let _decoded_pixels = buf.clone();", "oldString": "    // Collect imagedata (raw compressed IDAT data is not easily accessible via the png crate,\n    // so we store the decompressed pixel data)\n    let imagedata = buf.clone();

    // Parse chunks for metadata and extra checks
    let mut chunks = Vec::new();
    let mut metadata = Vec::new();
    let mut extradata = Vec::new();

    // Re-parse the raw PNG data for chunk info
    parse_png_chunks(data, &mut chunks, &mut metadata, &mut extradata);

    // Decompress raw IDAT data (with filter bytes, like Ruby's zpng imagedata)
    let raw_idat_data = decompress_idat_chunks(data).unwrap_or_default();

    // Check for extradata within IDAT stream
    // Total scanline size = (1 filter byte + stride) * height for standard PNG
    let expected_idat_size = (1 + stride) * height as usize;
    if raw_idat_data.len() > expected_idat_size {
        extradata.insert(0, raw_idat_data[expected_idat_size..].to_vec());
    }

    Ok(Image {
        format: ImageFormat::Png,
        width,
        height,
        pixels,
        scanlines,
        imagedata: raw_idat_data.clone(),
        raw_idat_data,
        extradata,
        chunks,
        metadata,
        alpha_used,
        bmp_header: None,
    })
}

fn decode_pixels(buf: &[u8], width: u32, height: u32, color_type: png::ColorType, _bit_depth: png::BitDepth) -> (Vec<Color>, bool) {
    let mut pixels = Vec::with_capacity((width * height) as usize);
    let mut alpha_used = false;

    let bytes_per_pixel: usize = match color_type {
        png::ColorType::Grayscale => 1,
        png::ColorType::GrayscaleAlpha => 2,
        png::ColorType::Rgb => 3,
        png::ColorType::Rgba => 4,
        png::ColorType::Indexed => 1,
    };

    let row_size = width as usize * bytes_per_pixel;

    for y in 0..height as usize {
        let row_start = y * row_size;
        for x in 0..width as usize {
            let idx = row_start + x * bytes_per_pixel;
            let color = match color_type {
                png::ColorType::Grayscale => {
                    let v = if idx < buf.len() { buf[idx] } else { 0 };
                    Color::new(v, v, v, 255)
                }
                png::ColorType::GrayscaleAlpha => {
                    let v = if idx < buf.len() { buf[idx] } else { 0 };
                    let a = if idx + 1 < buf.len() { buf[idx + 1] } else { 255 };
                    if a != 255 { alpha_used = true; }
                    Color::new(v, v, v, a)
                }
                png::ColorType::Rgb => {
                    let r = if idx < buf.len() { buf[idx] } else { 0 };
                    let g = if idx + 1 < buf.len() { buf[idx + 1] } else { 0 };
                    let b = if idx + 2 < buf.len() { buf[idx + 2] } else { 0 };
                    Color::new(r, g, b, 255)
                }
                png::ColorType::Rgba => {
                    let r = if idx < buf.len() { buf[idx] } else { 0 };
                    let g = if idx + 1 < buf.len() { buf[idx + 1] } else { 0 };
                    let b = if idx + 2 < buf.len() { buf[idx + 2] } else { 0 };
                    let a = if idx + 3 < buf.len() { buf[idx + 3] } else { 255 };
                    if a != 255 { alpha_used = true; }
                    Color::new(r, g, b, a)
                }
                png::ColorType::Indexed => {
                    // Indexed images should be expanded by the decoder
                    let v = if idx < buf.len() { buf[idx] } else { 0 };
                    Color::new(v, v, v, 255)
                }
            };
            pixels.push(color);
        }
    }

    (pixels, alpha_used)
}

/// Parse raw PNG data to extract chunk info, metadata, and extra data
fn parse_png_chunks(data: &[u8], chunks: &mut Vec<ChunkInfo>, metadata: &mut Vec<MetadataEntry>, extradata: &mut Vec<Vec<u8>>) {
    if data.len() < 8 {
        return;
    }

    let mut pos = 8; // Skip PNG signature

    while pos + 12 <= data.len() {
        let length = u32::from_be_bytes([data[pos], data[pos+1], data[pos+2], data[pos+3]]) as usize;
        pos += 4;

        if pos + 4 > data.len() { break; }
        let chunk_type = String::from_utf8_lossy(&data[pos..pos+4]).to_string();
        pos += 4;

        if pos + length > data.len() { break; }
        let chunk_data = data[pos..pos+length].to_vec();
        pos += length;

        // Skip CRC
        pos += 4;

        let is_text = matches!(chunk_type.as_str(), "tEXt" | "zTXt" | "iTXt");
        let is_idat = chunk_type == "IDAT";

        // Extract metadata from text chunks
        if chunk_type == "tEXt" {
            if let Some(null_pos) = chunk_data.iter().position(|&b| b == 0) {
                let key = String::from_utf8_lossy(&chunk_data[..null_pos]).to_string();
                let value = String::from_utf8_lossy(&chunk_data[null_pos+1..]).to_string();
                metadata.push(MetadataEntry { key, value });
            }
        } else if chunk_type == "zTXt" {
            if let Some(null_pos) = chunk_data.iter().position(|&b| b == 0) {
                let key = String::from_utf8_lossy(&chunk_data[..null_pos]).to_string();
                // byte after null is compression method (0 = deflate), rest is compressed data
                if null_pos + 2 < chunk_data.len() {
                    let compressed = &chunk_data[null_pos+2..];
                    if let Ok(decompressed) = decompress_zlib(compressed) {
                        let value = String::from_utf8_lossy(&decompressed).to_string();
                        metadata.push(MetadataEntry { key, value });
                    } else {
                        let value = String::from_utf8_lossy(compressed).to_string();
                        metadata.push(MetadataEntry { key, value });
                    }
                }
            }
        } else if chunk_type == "iTXt" {
            if let Some(null_pos) = chunk_data.iter().position(|&b| b == 0) {
                let key = String::from_utf8_lossy(&chunk_data[..null_pos]).to_string();
                // iTXt: keyword\0 compression_flag compression_method language_tag\0 translated_keyword\0 text
                let rest = &chunk_data[null_pos+1..];
                if rest.len() >= 2 {
                    let _compression_flag = rest[0];
                    let _compression_method = rest[1];
                    // Skip language tag and translated keyword (two more null-terminated strings)
                    let after_flags = &rest[2..];
                    let mut pos = 0;
                    // skip language tag
                    while pos < after_flags.len() && after_flags[pos] != 0 { pos += 1; }
                    pos += 1; // skip null
                    // skip translated keyword
                    while pos < after_flags.len() && after_flags[pos] != 0 { pos += 1; }
                    pos += 1; // skip null
                    if pos <= after_flags.len() {
                        let text_data = &after_flags[pos..];
                        let value = if _compression_flag == 1 {
                            decompress_zlib(text_data)
                                .map(|d| String::from_utf8_lossy(&d).to_string())
                                .unwrap_or_else(|_| String::from_utf8_lossy(text_data).to_string())
                        } else {
                            String::from_utf8_lossy(text_data).to_string()
                        };
                        metadata.push(MetadataEntry { key, value });
                    }
                }
            }
        }

        chunks.push(ChunkInfo {
            chunk_type,
            data: chunk_data,
            is_text,
            is_idat,
        });
    }

    // Check for data after IEND
    // Find IEND position
    if let Some(iend_pos) = find_iend(data) {
        let after_iend = iend_pos + 12; // IEND chunk is always 12 bytes (4 len + 4 type + 0 data + 4 crc)
        if after_iend < data.len() {
            extradata.push(data[after_iend..].to_vec());
        }
    }
}

fn find_iend(data: &[u8]) -> Option<usize> {
    for i in 0..data.len().saturating_sub(7) {
        if &data[i+4..i+8] == b"IEND" {
            return Some(i);
        }
    }
    None
}

/// Decompress zlib-compressed data
fn decompress_zlib(data: &[u8]) -> Result<Vec<u8>, String> {
    use flate2::read::ZlibDecoder;
    use std::io::Read;
    let mut decoder = ZlibDecoder::new(data);
    let mut result = Vec::new();
    decoder.read_to_end(&mut result).map_err(|e| e.to_string())?;
    Ok(result)
}

/// Collect all IDAT chunk data and decompress - this gives us the raw decompressed
/// stream including filter bytes, matching Ruby's ZPNG imagedata behavior
fn decompress_idat_chunks(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 8 {
        return Err("Too small".into());
    }

    let mut idat_data = Vec::new();
    let mut pos = 8; // Skip PNG signature

    while pos + 12 <= data.len() {
        let length = u32::from_be_bytes([data[pos], data[pos+1], data[pos+2], data[pos+3]]) as usize;
        pos += 4;
        if pos + 4 > data.len() { break; }
        let chunk_type = &data[pos..pos+4];
        pos += 4;
        if pos + length > data.len() { break; }

        if chunk_type == b"IDAT" {
            idat_data.extend_from_slice(&data[pos..pos+length]);
        }

        pos += length + 4; // data + CRC
    }

    if idat_data.is_empty() {
        return Err("No IDAT chunks".into());
    }

    decompress_zlib(&idat_data)
}
