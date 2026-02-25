use clap::Parser;
use colored::Colorize;

use crate::checker::{Checker, CheckerParams, PrimeMode, PixelAlignMode, StringsMode};
use crate::extractor::{Extractor, ExtractParams, BitOrder};
use crate::checker::scanline;
use crate::checker::zlib_check;
use crate::image::Image;

/// Detect steganography in PNG & BMP images
#[derive(Parser, Debug)]
#[command(name = "zsteg", version, about = "Detect steganography in PNG & BMP images")]
pub struct Cli {
    /// Image file(s) to analyze
    #[arg(required = true)]
    pub files: Vec<String>,

    /// Try all known methods
    #[arg(short = 'a', long = "all")]
    pub all: bool,

    /// Extract specified payload, NAME is like '1b,rgb,lsb'
    #[arg(short = 'E', long = "extract")]
    pub extract: Option<String>,

    /// Pixel iteration order (default: 'auto')
    #[arg(short = 'o', long = "order", default_value = "auto")]
    pub order: String,

    /// Channels (R/G/B/A) or combination, comma separated
    #[arg(short = 'c', long = "channels")]
    pub channels: Option<String>,

    /// Number of bits, single int or '1,3,5' or range '1-8'
    #[arg(short = 'b', long = "bits")]
    pub bits: Option<String>,

    /// Least significant bit comes first
    #[arg(long = "lsb")]
    pub lsb: bool,

    /// Most significant bit comes first
    #[arg(long = "msb")]
    pub msb: bool,

    /// Analyze/extract only prime bytes/pixels
    #[arg(short = 'P', long = "prime")]
    pub prime: bool,

    /// Prepend N zero bits
    #[arg(long = "shift")]
    pub shift: Option<u32>,

    /// Invert bits (XOR 0xff)
    #[arg(long = "invert")]
    pub invert: bool,

    /// Pixel-align hidden data
    #[arg(long = "pixel-align")]
    pub pixel_align: bool,

    /// Limit bytes checked, 0 = no limit (default: 256)
    #[arg(short = 'l', long = "limit", default_value = "256")]
    pub limit: usize,

    /// Disable file type detection (default: enabled)
    #[arg(long = "no-file")]
    pub no_file: bool,

    /// Disable ASCII strings finding
    #[arg(long = "no-strings")]
    pub no_strings: bool,

    /// ASCII strings find mode: first, all, longest, none
    #[arg(short = 's', long = "strings")]
    pub strings: Option<String>,

    /// Minimum string length (default: 8)
    #[arg(short = 'n', long = "min-str-len")]
    pub min_str_len: Option<usize>,

    /// Increase verbosity (can be repeated)
    #[arg(short = 'v', long = "verbose", action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Decrease verbosity (can be repeated)
    #[arg(short = 'q', long = "quiet", action = clap::ArgAction::Count)]
    pub quiet: u8,

    /// Force/disable color output
    #[arg(short = 'C', long = "color")]
    pub color: Option<bool>,
}

impl Cli {
    pub fn run(&self) {
        // Handle color
        if let Some(color) = self.color {
            colored::control::set_override(color);
        }

        // Separate actual files from param strings
        let mut files = Vec::new();
        let mut extra_params = Vec::new();

        for arg in &self.files {
            if arg.contains(',') && !std::path::Path::new(arg).exists() {
                extra_params.push(arg.clone());
            } else {
                files.push(arg.clone());
            }
        }

        for (idx, fname) in files.iter().enumerate() {
            if files.len() > 1 {
                if idx > 0 { println!(); }
                println!("{}", format!("[.] {}", fname).green());
            }

            let image = match Image::load(fname) {
                Ok(img) => img,
                Err(e) => {
                    eprintln!("{}", format!("[!] {}", e).red());
                    continue;
                }
            };

            if let Some(ref extract_name) = self.extract {
                // Extract mode
                let name = if !extra_params.is_empty() {
                    extra_params[0].clone()
                } else {
                    extract_name.clone()
                };
                self.do_extract(&image, &name);
            } else {
                // Check mode
                let mut params = self.build_checker_params();

                // Apply extra param string overrides
                for ps in &extra_params {
                    apply_param_string(&mut params, ps);
                }

                let mut checker = Checker::new(&image, params);
                checker.check();
            }
        }
    }

    fn build_checker_params(&self) -> CheckerParams {
        let verbose = self.verbose as i32 - self.quiet as i32;

        let mut params = CheckerParams {
            verbose,
            limit: self.limit,
            order: self.order.clone(),
            file_detection: !self.no_file,
            shift: self.shift.unwrap_or(0),
            invert: self.invert,
            ..Default::default()
        };

        if self.all {
            params.prime = PrimeMode::All;
            params.order = "all".into();
            params.pixel_align = PixelAlignMode::All;
            params.bits = (1..=8).collect();
            params.extra_checks = true;
        }

        if let Some(ref channels) = self.channels {
            params.channels = Some(channels.split(',').map(String::from).collect());
            params.extra_checks = false;
        }

        if let Some(ref bits_str) = self.bits {
            params.bits = parse_bits_arg(bits_str);
            params.extra_checks = false;
        }

        if self.lsb {
            params.bit_order = Some(BitOrder::Lsb);
        }
        if self.msb {
            params.bit_order = Some(BitOrder::Msb);
        }

        if self.prime {
            params.prime = PrimeMode::Single;
            params.extra_checks = false;
        }

        if self.pixel_align {
            params.pixel_align = PixelAlignMode::Single;
        }

        if self.no_strings {
            params.strings = StringsMode::None;
        }

        if let Some(ref s) = self.strings {
            params.strings = match s.as_str() {
                "first" => StringsMode::First,
                "all" => StringsMode::All,
                "longest" => StringsMode::Longest,
                "none" | "no" => StringsMode::None,
                _ => StringsMode::First,
            };
        }

        if let Some(min) = self.min_str_len {
            params.min_str_len = Some(min);
        }

        params
    }

    fn do_extract(&self, image: &Image, name: &str) {
        let data = extract_data(image, name, self.limit);
        match data {
            Some(d) => {
                if name.contains("zlib") {
                    if let Some(r) = zlib_check::check_data(&d) {
                        use std::io::Write;
                        let _ = std::io::stdout().write_all(&r.data);
                    } else {
                        eprintln!("cannot decompress with zlib");
                    }
                } else {
                    use std::io::Write;
                    let _ = std::io::stdout().write_all(&d);
                }
            }
            None => {
                eprintln!("No data extracted");
            }
        }
    }
}

fn extract_data(image: &Image, name: &str, limit: usize) -> Option<Vec<u8>> {
    if name.contains("scanline") {
        return scanline::check_image(image);
    }

    if name.contains("imagedata") {
        if name.contains("extradata") {
            // extradata:imagedata
            let total: usize = image.scanlines.iter().map(|s| s.size()).sum();
            if total < image.imagedata.len() {
                return Some(image.imagedata[total..].to_vec());
            }
            return None;
        }
        return Some(image.imagedata.clone());
    }

    if name.starts_with("extradata:") {
        if let Ok(idx) = name["extradata:".len()..].parse::<usize>() {
            return image.extradata.get(idx).cloned();
        }
        return None;
    }

    if name.starts_with("chunk:") {
        let parts: Vec<&str> = name.split(':').collect();
        if let Ok(idx) = parts[1].parse::<usize>() {
            return image.chunks.get(idx).map(|c| c.data.clone());
        }
        return None;
    }

    // Parse as param string
    let mut params = ExtractParams::default();
    params.limit = limit;
    apply_extract_param_string(&mut params, name);

    let mut extractor = Extractor::new(image, -2);
    Some(extractor.extract(&params))
}

fn apply_extract_param_string(params: &mut ExtractParams, s: &str) {
    for part in s.split(',') {
        match part {
            "lsb" => params.bit_order = BitOrder::Lsb,
            "msb" => params.bit_order = BitOrder::Msb,
            "prime" => params.prime = true,
            "zlib" => { /* handled separately in extract logic */ }
            _ => {
                // Handle pixel_align suffix: "1bp" or "b1p"
                let (part_clean, pa) = if part.ends_with('p') {
                    (&part[..part.len()-1], true)
                } else {
                    (part, false)
                };
                if pa { params.pixel_align = true; }

                if let Some(rest) = part_clean.strip_suffix('b') {
                    if let Ok(b) = rest.parse::<u32>() {
                        params.bits = b;
                    }
                } else if let Some(rest) = part_clean.strip_prefix('b') {
                    if let Ok(b) = rest.parse::<u32>() {
                        params.bits = b;
                    }
                } else if part_clean.chars().all(|c| "rgba".contains(c)) && !part_clean.is_empty() {
                    params.channels = vec![part_clean.to_string()];
                } else if part_clean.chars().all(|c| "xyXYbB".contains(c)) && part_clean.len() == 2 {
                    params.order = part_clean.to_string();
                }
            }
        }
    }
}

fn apply_param_string(params: &mut CheckerParams, s: &str) {
    for part in s.split(',') {
        match part {
            "lsb" => params.bit_order = Some(BitOrder::Lsb),
            "msb" => params.bit_order = Some(BitOrder::Msb),
            "prime" => params.prime = PrimeMode::Single,
            _ => {
                if let Some(rest) = part.strip_suffix('b') {
                    if let Ok(b) = rest.parse::<u32>() {
                        params.bits = vec![b];
                    }
                } else if let Some(rest) = part.strip_prefix('b') {
                    if let Ok(b) = rest.parse::<u32>() {
                        params.bits = vec![b];
                    }
                } else if part.chars().all(|c| "rgba".contains(c)) && !part.is_empty() {
                    params.channels = Some(vec![part.to_string()]);
                } else if part.chars().all(|c| "xyXYbB".contains(c)) && part.len() == 2 {
                    params.order = part.to_string();
                }
            }
        }
    }
}

fn parse_bits_arg(s: &str) -> Vec<u32> {
    let s = s.trim();

    // Handle pixel_align suffix
    let (s, _pixel_align) = if s.ends_with('p') {
        (&s[..s.len()-1], true)
    } else {
        (s, false)
    };

    if s == "all" {
        return (1..=8).collect();
    }

    let mut result = Vec::new();
    for part in s.split(',') {
        if part.contains('-') {
            let range: Vec<&str> = part.split('-').collect();
            if range.len() == 2 {
                if let (Ok(start), Ok(end)) = (parse_single_bits(range[0]), parse_single_bits(range[1])) {
                    for b in start..=end {
                        result.push(b);
                    }
                }
            }
        } else {
            if let Ok(b) = parse_single_bits(part) {
                result.push(b);
            }
        }
    }

    result.sort();
    result.dedup();
    if result.is_empty() {
        vec![1]
    } else {
        result
    }
}

fn parse_single_bits(s: &str) -> Result<u32, String> {
    let s = s.trim();
    if s == "1" {
        Ok(1)
    } else if s.starts_with("0x") || s.starts_with("0X") {
        u32::from_str_radix(&s[2..], 16).map(|v| 0x100 + v).map_err(|e| e.to_string())
    } else if s.starts_with("0b") || s.starts_with("0B") {
        u32::from_str_radix(&s[2..], 2).map(|v| 0x100 + v).map_err(|e| e.to_string())
    } else if s.chars().all(|c| c == '0' || c == '1') && s.len() == 8 {
        u32::from_str_radix(s, 2).map(|v| 0x100 + v).map_err(|e| e.to_string())
    } else {
        s.parse::<u32>().map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_bits_simple() {
        assert_eq!(parse_bits_arg("1"), vec![1]);
        assert_eq!(parse_bits_arg("1,2,3"), vec![1, 2, 3]);
        assert_eq!(parse_bits_arg("1-4"), vec![1, 2, 3, 4]);
    }
}
