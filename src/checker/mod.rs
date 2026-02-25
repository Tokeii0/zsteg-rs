pub mod scanline;
pub mod steganography_png;
pub mod wbstego;
pub mod zlib_check;

use std::collections::HashSet;
use colored::Colorize;

use crate::image::{Image, ImageFormat};
use crate::extractor::{Extractor, ExtractParams, BitOrder};
use crate::result::*;

pub const DEFAULT_BITS: &[u32] = &[1, 2, 3, 4];
pub const DEFAULT_LIMIT: usize = 256;
pub const DEFAULT_MIN_STR_LEN: usize = 8;

/// Main checker that coordinates all steganography detection
pub struct Checker<'a> {
    pub image: &'a Image,
    pub params: CheckerParams,
    extractor: Extractor<'a>,
    cache: HashSet<Vec<u8>>,
    was_titles: HashSet<String>,
    pub results: Vec<CheckResult>,
    found_anything: bool,
    need_cr: bool,
    verbose: i32,
    quiet: bool,
    min_str_len: usize,
    min_wholetext_len: usize,
    channels: Vec<String>,
    max_hidden_size: usize,
    extra_checks: bool,
}

/// Parameters for the checker
#[derive(Debug, Clone)]
pub struct CheckerParams {
    pub bits: Vec<u32>,
    pub order: String,
    pub limit: usize,
    pub verbose: i32,
    pub channels: Option<Vec<String>>,
    pub bit_order: Option<BitOrder>,
    pub prime: PrimeMode,
    pub pixel_align: PixelAlignMode,
    pub strings: StringsMode,
    pub min_str_len: Option<usize>,
    pub extra_checks: bool,
    pub file_detection: bool,
    pub invert: bool,
    pub shift: u32,
    pub step: u32,
    pub ystep: u32,
    pub quiet: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PrimeMode {
    None,
    Single,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PixelAlignMode {
    None,
    Single,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum StringsMode {
    First,
    All,
    Longest,
    None,
}

impl Default for CheckerParams {
    fn default() -> Self {
        Self {
            bits: DEFAULT_BITS.to_vec(),
            order: "auto".into(),
            limit: DEFAULT_LIMIT,
            verbose: 0,
            channels: None,
            bit_order: None,
            prime: PrimeMode::None,
            pixel_align: PixelAlignMode::None,
            strings: StringsMode::First,
            min_str_len: None,
            extra_checks: true,
            file_detection: true,
            invert: false,
            shift: 0,
            step: 1,
            ystep: 1,
            quiet: false,
        }
    }
}

impl<'a> Checker<'a> {
    pub fn new(image: &'a Image, params: CheckerParams) -> Self {
        let channels = params.channels.clone().unwrap_or_else(|| {
            if image.alpha_used() {
                vec!["r".into(), "g".into(), "b".into(), "a".into(), "rgb".into(), "bgr".into(), "rgba".into(), "abgr".into()]
            } else {
                vec!["r".into(), "g".into(), "b".into(), "rgb".into(), "bgr".into()]
            }
        });

        let (min_str_len, min_wholetext_len) = if let Some(msl) = params.min_str_len {
            (msl, msl)
        } else {
            (DEFAULT_MIN_STR_LEN, DEFAULT_MIN_STR_LEN - 2)
        };

        let verbose = params.verbose;
        let extra_checks = params.extra_checks;
        let quiet = params.quiet;

        Self {
            image,
            extractor: Extractor::new(image, verbose),
            params: params.clone(),
            cache: HashSet::new(),
            was_titles: HashSet::new(),
            results: Vec::new(),
            found_anything: false,
            need_cr: false,
            verbose,
            quiet,
            min_str_len,
            min_wholetext_len,
            channels,
            max_hidden_size: 0,
            extra_checks,
        }
    }

    /// Run all checks and return results
    pub fn check(&mut self) -> Vec<CheckResult> {
        self.found_anything = false;

        if self.extra_checks {
            self.check_extradata();
            self.check_metadata();
            self.check_imagedata();
            self.check_chunks();
        }

        // Determine iteration orders
        let orders: Vec<String> = if self.image.format == ImageFormat::Bmp {
            match self.params.order.to_lowercase().as_str() {
                "all" => vec!["bY", "xY", "xy", "yx", "XY", "YX", "Xy", "yX", "Yx"]
                    .into_iter().map(String::from).collect(),
                "auto" => vec!["bY".into(), "xY".into()],
                _ => self.params.order.split(',').map(String::from).collect(),
            }
        } else {
            match self.params.order.to_lowercase().as_str() {
                "all" => vec!["xy", "yx", "XY", "YX", "Xy", "yX", "xY", "Yx"]
                    .into_iter().map(String::from).collect(),
                "auto" => vec!["xy".into()],
                _ => self.params.order.split(',').map(String::from).collect(),
            }
        };

        let unique_orders: Vec<String> = {
            let mut seen = HashSet::new();
            orders.into_iter().filter(|o| seen.insert(o.clone())).collect()
        };

        let prime_modes = if self.params.prime == PrimeMode::All {
            vec![false, true]
        } else {
            vec![self.params.prime == PrimeMode::Single]
        };

        let bits_list: Vec<u32> = {
            let mut seen = HashSet::new();
            self.params.bits.iter().filter(|b| seen.insert(**b)).cloned().collect()
        };

        for order in &unique_orders {
            for &prime in &prime_modes {
                for &bits in &bits_list {
                    if self.params.pixel_align == PixelAlignMode::All {
                        for pixel_align in [false, true] {
                            // Skip when output would be identical
                            if pixel_align && (8 % bits) == 0 {
                                continue;
                            }
                            if order.contains('b') || order.contains('B') {
                                self.check_channels(None, bits, order, prime, pixel_align);
                            } else {
                                let channels = self.channels.clone();
                                for ch in &channels {
                                    self.check_channels(Some(ch), bits, order, prime, pixel_align);
                                }
                            }
                        }
                    } else {
                        let pixel_align = self.params.pixel_align == PixelAlignMode::Single;
                        if order.contains('b') || order.contains('B') {
                            self.check_channels(None, bits, order, prime, pixel_align);
                        } else {
                            let channels = self.channels.clone();
                            for ch in &channels {
                                self.check_channels(Some(ch), bits, order, prime, pixel_align);
                            }
                        }
                    }
                }
            }
        }

        if !self.quiet {
            if self.found_anything {
                if self.need_cr {
                    eprint!("\r{:20}\r", "");
                }
            } else {
                eprintln!("\r[=] nothing :(                    ");
            }

            if self.extra_checks {
                crate::analyzer::Analyzer::new(self.image).analyze();
            }
        }

        self.results.clone()
    }

    fn check_imagedata(&mut self) {
        if !self.image.imagedata.is_empty() {
            self.process_result_data(&self.image.imagedata.clone(), "imagedata", true, true);
        }
    }

    fn check_chunks(&mut self) {
        for (idx, chunk) in self.image.chunks.iter().enumerate() {
            if chunk.data.len() < 5 || chunk.is_text || chunk.is_idat {
                continue;
            }
            let title = format!("chunk:{}:{}", idx, chunk.chunk_type);
            self.process_result_data(&chunk.data.clone(), &title, true, true);
        }
    }

    fn check_extradata(&mut self) {
        // Check scanline extra data
        if let Some(data) = scanline::check_image(self.image) {
            if !data.is_empty() {
                self.found_anything = true;
                let title = "scanline extradata";
                self.show_title(title, true);
                self.process_result_data(&data, title, false, true);
            }
        }

        // Check for extra data after image
        for (idx, extra) in self.image.extradata.iter().enumerate() {
            if !extra.is_empty() {
                self.found_anything = true;
                let title = format!("extradata:{}", idx);
                self.show_title(&title, true);
                self.process_result_data(extra, &title, false, true);
            }
        }

        // Check steganography-png
        if let Some(result) = steganography_png::check_image(self.image) {
            self.found_anything = true;
            self.show_title("image", true);
            self.results.push(CheckResult::SteganographyPng(result.clone()));
            if !self.quiet { println!("{}", result); }
        }
    }

    fn check_metadata(&mut self) {
        for entry in self.image.metadata.clone() {
            self.found_anything = true;
            let title = format!("meta {}", entry.key);
            self.show_title(&title, false);
            self.process_result_data(entry.value.as_bytes(), &title, false, true);
        }
    }

    fn check_channels(&mut self, channels: Option<&String>, bits: u32, order: &str, prime: bool, pixel_align: bool) {
        // Try both LSB and MSB if bit_order not specified
        if self.params.bit_order.is_none() {
            self.check_channels_with_bit_order(channels, bits, order, prime, pixel_align, BitOrder::Lsb);
            self.check_channels_with_bit_order(channels, bits, order, prime, pixel_align, BitOrder::Msb);
            return;
        }
        self.check_channels_with_bit_order(channels, bits, order, prime, pixel_align, self.params.bit_order.unwrap());
    }

    fn check_channels_with_bit_order(&mut self, channels: Option<&String>, bits: u32, order: &str, prime: bool, pixel_align: bool, bit_order: BitOrder) {
        // Parse channels
        let nbits = if bits <= 8 { bits } else { (bits & 0xff).count_ones() };

        let (parsed_channels, show_bits) = if let Some(ch_str) = channels {
            if ch_str.len() > 1 && ch_str.chars().nth(1).map(|c| c.is_ascii_digit()).unwrap_or(false) {
                // 'r3g2b3' format
                let mut chs = Vec::new();
                let mut cbits = 0u32;
                let chars: Vec<char> = ch_str.chars().collect();
                let mut i = 0;
                while i + 1 < chars.len() {
                    let c = chars[i];
                    let b: u32 = chars[i+1].to_digit(10).unwrap_or(1);
                    chs.push(format!("{}{}", c, b));
                    cbits += b;
                    i += 2;
                }
                self.max_hidden_size = (cbits as usize) * self.image.width as usize;
                (chs, false)
            } else {
                // 'rgb' format - split into individual chars
                let chs: Vec<String> = ch_str.chars().map(|c| c.to_string()).collect();
                self.max_hidden_size = chs.len() * self.image.width as usize * nbits as usize;
                (chs, true)
            }
        } else if order.to_lowercase().contains('b') {
            self.max_hidden_size = self.image.scanlines.first()
                .map(|sl| sl.decoded_bytes.len() * nbits as usize)
                .unwrap_or(0);
            (Vec::new(), true)
        } else {
            return;
        };

        self.max_hidden_size = self.max_hidden_size * self.image.height as usize / 8;

        // Build title
        let bits_tag = if show_bits {
            if bits > 0x100 {
                let mask = bits & 0xff;
                let ones = mask.count_ones();
                let mask_bin = format!("{:08b}", mask);
                if mask_bin.ends_with(&"1".repeat(ones as usize)) && (1..=8).contains(&ones) {
                    format!("b{}", ones)
                } else {
                    format!("b{}", mask_bin)
                }
            } else {
                format!("b{}", bits)
            }
        } else {
            String::new()
        };

        let bits_tag_full = if pixel_align {
            format!("{}p", bits_tag)
        } else {
            bits_tag
        };

        let channels_str = channels.map(|s| s.as_str()).unwrap_or("");
        let bit_order_str = match bit_order {
            BitOrder::Lsb => "lsb",
            BitOrder::Msb => "msb",
        };
        let prime_str = if prime { ",prime" } else { "" };

        let title = format!("{},{},{},{}{}", bits_tag_full, channels_str, bit_order_str, order, prime_str);

        if self.was_titles.contains(&title) {
            return;
        }
        self.was_titles.insert(title.clone());

        self.show_title(&title, false);

        // Build extraction params
        let extract_params = ExtractParams {
            bits,
            order: order.to_string(),
            bit_order,
            channels: parsed_channels,
            prime,
            shift: self.params.shift,
            step: self.params.step,
            ystep: self.params.ystep,
            limit: self.params.limit,
            invert: self.params.invert,
            pixel_align,
            strip_tail_zeroes: true,
        };

        let mut data = self.extractor.extract(&extract_params);

        if self.params.invert {
            for byte in data.iter_mut() {
                *byte ^= 0xff;
            }
        }

        let showed = self.process_result_data(&data, &title, false, false);
        self.need_cr = !showed;
        self.found_anything |= showed;
    }

    fn show_title(&self, title: &str, important: bool) {
        if self.quiet { return; }
        if important {
            eprint!("\r{:<20}.. ", title.bright_red());
        } else {
            eprint!("\r{:<20}.. ", title.dimmed());
        }
    }

    /// Process extracted data and check for steganographic content
    /// Returns true if something interesting was displayed
    fn process_result_data(&mut self, data: &[u8], title: &str, show_title: bool, special: bool) -> bool {
        if data.is_empty() {
            return false;
        }

        // Check cache
        if self.cache.contains(data) {
            if self.verbose > 1 && !self.quiet {
                println!("{}", format!("[same as cached]").dimmed());
                return true;
            }
            return false;
        }
        self.cache.insert(data.to_vec());

        // Try to identify the data
        if let Some(result) = self.data2result(data, title) {
            let verbose = if special { self.verbose.max(2) } else { self.verbose };

            match verbose {
                v if v <= 0 => {
                    if !result.is_one_char() {
                        if show_title {
                            self.show_title(title, false);
                        }
                        if !self.quiet { println!("{}", result); }
                        self.results.push(result);
                        return true;
                    }
                    false
                }
                _ => {
                    if show_title {
                        self.show_title(title, false);
                    }
                    if !self.quiet { println!("{}", result); }
                    self.results.push(result.clone());

                    if self.verbose > 1 && !result.is_one_char() && !result.is_whole_text() && !self.quiet {
                        let limit = if self.params.limit > 0 { self.params.limit } else { data.len() };
                        let show_data = &data[..data.len().min(limit)];
                        print_hexdump(show_data);
                    }
                    true
                }
            }
        } else {
            if self.verbose > 1 && !self.quiet {
                if show_title {
                    self.show_title(title, false);
                }
                println!();
                let limit = if self.params.limit > 0 { self.params.limit } else { data.len() };
                let show_data = &data[..data.len().min(limit)];
                print_hexdump(show_data);
                return true;
            }
            false
        }
    }

    /// Identify data type and return a result
    fn data2result(&self, data: &[u8], title: &str) -> Option<CheckResult> {
        // Check if all one character
        if is_one_char(data) {
            return Some(CheckResult::OneChar(OneChar {
                ch: data[0],
                count: data.len(),
            }));
        }

        // Check for OpenStego
        if let Some(idx) = find_bytes(data, b"OPENSTEGO") {
            if idx + 9 + 10 <= data.len() {
                let pos = idx + 9;
                return Some(CheckResult::OpenStego(OpenStegoResult {
                    version: data.get(pos).copied().unwrap_or(0),
                    data_len: read_u32_be(&data[pos+1..]),
                    channel_bits: read_u16_be(&data[pos+5..]),
                    fname_len: read_u16_be(&data[pos+7..]),
                    compress: data.get(pos+9).copied().unwrap_or(0),
                    encrypt: data.get(pos+10).copied().unwrap_or(0),
                    fname: {
                        let flen = read_u16_be(&data[pos+7..]) as usize;
                        if pos + 11 + flen <= data.len() {
                            String::from_utf8_lossy(&data[pos+11..pos+11+flen]).to_string()
                        } else {
                            String::new()
                        }
                    },
                }));
            }
        }

        // Check for Camouflage (only in extradata)
        if title.contains("extradata") && data.len() >= 6 {
            if data[0] == 0x00 && data[1] == 0x00 && data.len() >= 6
                && data[3] == 0xed && data[4] == 0xcd && data[5] == 0x01
            {
                let hidden_len = if data.len() >= 0x1e {
                    u32::from_le_bytes([
                        data.get(0x1a).copied().unwrap_or(0),
                        data.get(0x1b).copied().unwrap_or(0),
                        data.get(0x1c).copied().unwrap_or(0),
                        data.get(0x1d).copied().unwrap_or(0),
                    ])
                } else { 0 };

                let host_orig = if data.len() > 300 && data[data.len()-4..] == *b"    " {
                    let pos = data.len() - 281;
                    Some(u32::from_le_bytes([
                        data.get(pos).copied().unwrap_or(0),
                        data.get(pos+1).copied().unwrap_or(0),
                        data.get(pos+2).copied().unwrap_or(0),
                        data.get(pos+3).copied().unwrap_or(0),
                    ]))
                } else { None };

                return Some(CheckResult::Camouflage(CamouflageResult {
                    hidden_data_len: hidden_len,
                    host_orig_len: host_orig,
                }));
            }
        }

        // Check WBStego (only for 1-bit LSB, with proper channel restrictions)
        // Ruby: BMP requires byte order (b/B), PNG requires BGR channels
        if title.contains("b1,") && title.contains("lsb") {
            let is_bmp = self.image.format == ImageFormat::Bmp;
            let wbstego_ok = if is_bmp {
                title.contains("bY") || title.contains("by") || title.contains("By") || title.contains("BY")
            } else {
                title.contains(",bgr,")
            };
            if wbstego_ok {
                if let Some(result) = wbstego::check(data, self.image, self.max_hidden_size) {
                    return Some(CheckResult::WbStego(result));
                }
            }
        }

        // Check if whole text (all printable ASCII)
        if data.len() >= self.min_wholetext_len && is_all_printable(data) {
            return Some(CheckResult::WholeText(TextResult {
                text: String::from_utf8_lossy(data).to_string(),
                offset: 0,
                kind: TextKind::Whole,
            }));
        }

        // Check file type using magic bytes
        if self.params.file_detection {
            if let Some(result) = detect_file_type(data) {
                return Some(CheckResult::FileType(result));
            }
        }

        // Check zlib
        if let Some(result) = zlib_check::check_data(data) {
            return Some(CheckResult::ZlibData(result));
        }

        // Check for ASCII strings
        match self.params.strings {
            StringsMode::First => {
                if let Some(result) = find_first_string(data, self.min_str_len) {
                    return Some(CheckResult::PartialText(result));
                }
            }
            StringsMode::All => {
                let results = find_all_strings(data, self.min_str_len);
                if !results.is_empty() {
                    // Return first result (others shown via show_result)
                    // TODO: support returning multiple results
                    return Some(CheckResult::PartialText(results.into_iter().next().unwrap()));
                }
            }
            StringsMode::Longest => {
                if let Some(result) = find_longest_string(data, self.min_str_len) {
                    return Some(CheckResult::PartialText(result));
                }
            }
            StringsMode::None => {}
        }

        None
    }
}

/// Check if all bytes in data are the same character repeated
fn is_one_char(data: &[u8]) -> bool {
    if data.len() < 2 {
        return false;
    }
    let first = data[0];
    data.iter().all(|&b| b == first)
}

/// Check if all bytes are printable ASCII (including \r, \n, \t)
fn is_all_printable(data: &[u8]) -> bool {
    data.iter().all(|&b| (0x20..=0x7e).contains(&b) || b == b'\r' || b == b'\n' || b == b'\t')
}

/// Find a byte pattern in data
fn find_bytes(data: &[u8], pattern: &[u8]) -> Option<usize> {
    data.windows(pattern.len()).position(|w| w == pattern)
}

fn read_u32_be(data: &[u8]) -> u32 {
    if data.len() < 4 { return 0; }
    u32::from_be_bytes([data[0], data[1], data[2], data[3]])
}

fn read_u16_be(data: &[u8]) -> u16 {
    if data.len() < 2 { return 0; }
    u16::from_be_bytes([data[0], data[1]])
}

/// Detect file type using magic bytes
fn detect_file_type(data: &[u8]) -> Option<FileTypeResult> {
    if data.len() < 5 {
        return None;
    }

    let title = if data.starts_with(b"\x89PNG") {
        "PNG image data"
    } else if data.starts_with(b"\xff\xd8\xff") {
        "JPEG image data"
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        "GIF image data"
    } else if data.starts_with(b"BM") && data.len() > 14 {
        "PC bitmap"
    } else if data.starts_with(b"PK\x03\x04") {
        "Zip archive data"
    } else if data.starts_with(b"Rar!") {
        "RAR archive data"
    } else if data.starts_with(b"7z\xbc\xaf") {
        "7-zip archive data"
    } else if data.starts_with(b"%PDF") {
        "PDF document"
    } else if data.starts_with(b"\x1f\x8b") {
        "gzip compressed data"
    } else if data.starts_with(b"RIFF") && data.len() > 12 {
        if &data[8..12] == b"WAVE" { "RIFF (little-endian) data, WAVE audio" }
        else if &data[8..12] == b"AVI " { "RIFF (little-endian) data, AVI" }
        else { "RIFF data" }
    } else if data.starts_with(b"\x7fELF") {
        "ELF"
    } else if data.starts_with(b"MZ") && data.len() > 64 {
        // Could be DOS/PE executable - but this is a common false positive, skip it
        return None;
    } else if data.starts_with(b"\xca\xfe\xba\xbe") {
        "Java class data"
    } else if data.starts_with(b"<!DOCTYPE") || data.starts_with(b"<html") || data.starts_with(b"<HTML") {
        "HTML document"
    } else if data.starts_with(b"<?xml") {
        "XML document"
    } else {
        return None;
    };

    Some(FileTypeResult {
        title: title.to_string(),
        data_preview: data[..data.len().min(32)].to_vec(),
    })
}

/// Find first string of min_len printable ASCII characters
fn find_first_string(data: &[u8], min_len: usize) -> Option<TextResult> {
    let mut start = None;
    for (i, &b) in data.iter().enumerate() {
        if is_printable_byte(b) {
            if start.is_none() {
                start = Some(i);
            }
        } else {
            if let Some(s) = start {
                if i - s >= min_len {
                    let text = String::from_utf8_lossy(&data[s..i]).to_string();
                    return Some(TextResult {
                        text,
                        offset: s,
                        kind: TextKind::Partial,
                    });
                }
            }
            start = None;
        }
    }
    // Check tail
    if let Some(s) = start {
        if data.len() - s >= min_len {
            let text = String::from_utf8_lossy(&data[s..]).to_string();
            return Some(TextResult {
                text,
                offset: s,
                kind: TextKind::Partial,
            });
        }
    }
    None
}

/// Find all strings
fn find_all_strings(data: &[u8], min_len: usize) -> Vec<TextResult> {
    let mut results = Vec::new();
    let mut start = None;
    for (i, &b) in data.iter().enumerate() {
        if is_printable_byte(b) {
            if start.is_none() {
                start = Some(i);
            }
        } else {
            if let Some(s) = start {
                if i - s >= min_len {
                    let text = String::from_utf8_lossy(&data[s..i]).to_string();
                    results.push(TextResult {
                        text,
                        offset: s,
                        kind: TextKind::Partial,
                    });
                }
            }
            start = None;
        }
    }
    if let Some(s) = start {
        if data.len() - s >= min_len {
            let text = String::from_utf8_lossy(&data[s..]).to_string();
            results.push(TextResult {
                text,
                offset: s,
                kind: TextKind::Partial,
            });
        }
    }
    results
}

/// Find longest string
fn find_longest_string(data: &[u8], min_len: usize) -> Option<TextResult> {
    let all = find_all_strings(data, min_len);
    all.into_iter().max_by_key(|r| r.text.len())
}

fn is_printable_byte(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || b == b'\r' || b == b'\n' || b == b'\t'
}

/// Print a hexdump of the data
pub fn print_hexdump(data: &[u8]) {
    for (i, chunk) in data.chunks(16).enumerate() {
        let offset = i * 16;
        print!("    {:08x}  ", offset);
        for (j, &byte) in chunk.iter().enumerate() {
            if j == 8 { print!(" "); }
            print!("{:02x} ", byte);
        }
        // Pad if short
        for j in chunk.len()..16 {
            if j == 8 { print!(" "); }
            print!("   ");
        }
        print!(" |");
        for &byte in chunk {
            if (0x20..=0x7e).contains(&byte) {
                print!("{}", byte as char);
            } else {
                print!(".");
            }
        }
        println!("|");
    }
}
