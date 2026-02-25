pub mod png_image;
pub mod bmp_image;

use std::fmt;
use std::path::Path;

/// Pixel color with RGBA channels
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Color {
    pub fn new(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    pub fn channel(&self, ch: char) -> u8 {
        match ch {
            'r' | 'R' => self.r,
            'g' | 'G' => self.g,
            'b' | 'B' => self.b,
            'a' | 'A' => self.a,
            _ => panic!("Invalid channel: {}", ch),
        }
    }
}

impl fmt::Display for Color {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Color(r={}, g={}, b={}, a={})", self.r, self.g, self.b, self.a)
    }
}

/// Image format
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageFormat {
    Png,
    Bmp,
}

/// Scanline data for image
#[derive(Clone, Debug)]
pub struct Scanline {
    pub decoded_bytes: Vec<u8>,
    pub width: u32,
    pub bpp: u32,
    pub filter_byte: Option<u8>, // PNG scanlines have a filter byte
}

impl Scanline {
    pub fn size(&self) -> usize {
        self.decoded_bytes.len()
    }
}

/// PNG chunk data
#[derive(Clone, Debug)]
pub struct ChunkInfo {
    pub chunk_type: String,
    pub data: Vec<u8>,
    pub is_text: bool,
    pub is_idat: bool,
}

/// Metadata key-value pair
#[derive(Clone, Debug)]
pub struct MetadataEntry {
    pub key: String,
    pub value: String,
}

/// Unified image abstraction over PNG and BMP
pub struct Image {
    pub format: ImageFormat,
    pub width: u32,
    pub height: u32,
    pixels: Vec<Color>,
    pub scanlines: Vec<Scanline>,
    pub imagedata: Vec<u8>,
    /// Raw decompressed IDAT data (includes filter bytes for PNG)
    pub raw_idat_data: Vec<u8>,
    pub extradata: Vec<Vec<u8>>,
    pub chunks: Vec<ChunkInfo>,
    pub metadata: Vec<MetadataEntry>,
    pub alpha_used: bool,
    // BMP-specific header info
    pub bmp_header: Option<BmpHeader>,
}

/// BMP header info needed for WBStego
#[derive(Clone, Debug)]
pub struct BmpHeader {
    pub bi_compression: u32,
    pub bi_bit_count: u16,
    pub imagedata_size: usize,
}

impl Image {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let path = path.as_ref();
        let ext = path.extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();

        // Also check magic bytes
        let data = std::fs::read(path).map_err(|e| format!("Cannot read file: {}", e))?;
        Self::load_from_bytes(&data, &ext)
    }

    pub fn load_from_bytes(data: &[u8], ext_hint: &str) -> Result<Self, String> {
        if data.len() < 4 {
            return Err("File too small".into());
        }

        if &data[0..2] == b"BM" || ext_hint == "bmp" {
            bmp_image::load_bmp(data)
        } else if &data[0..4] == b"\x89PNG" || ext_hint == "png" {
            png_image::load_png(data)
        } else {
            // Try PNG first, then BMP
            png_image::load_png(data)
                .or_else(|_| bmp_image::load_bmp(data))
                .map_err(|_| "Unsupported image format".into())
        }
    }

    pub fn pixel_count(&self) -> usize {
        self.pixels.len()
    }

    pub fn get_pixel(&self, x: u32, y: u32) -> Color {
        if x >= self.width || y >= self.height {
            return Color::new(0, 0, 0, 0);
        }
        self.pixels[(y * self.width + x) as usize]
    }

    pub fn alpha_used(&self) -> bool {
        self.alpha_used
    }

    /// Get imagedata size for BMP WBStego calculations
    pub fn imagedata_size(&self) -> usize {
        self.imagedata.len()
    }
}
