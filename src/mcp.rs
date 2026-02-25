use rmcp::model::*;
use rmcp::{tool, ServerHandler};
use schemars;
use serde;
use std::path::Path;

use crate::checker::{Checker, CheckerParams, PrimeMode, PixelAlignMode, StringsMode};
use crate::extractor::ExtractParams;
use crate::image::Image;
use crate::result::CheckResult;

/// MCP server for steganography analysis
#[derive(Debug, Clone, Default)]
pub struct ZstegMcp;

// ──────────── Tool Implementations ────────────

#[tool(tool_box)]
impl ZstegMcp {
    /// Analyze an image for hidden steganographic data. Returns all detected hidden messages,
    /// file signatures, WBStego, OpenStego, Camouflage, and other steganographic artifacts.
    #[tool(description = "Analyze an image (PNG/BMP) for hidden steganographic data. Returns all detected hidden messages, embedded files, metadata anomalies, and steganographic tool signatures.")]
    fn analyze(
        &self,
        #[tool(param)]
        #[schemars(description = "Absolute path to the image file (PNG or BMP)")]
        file_path: String,
        #[tool(param)]
        #[schemars(description = "Verbosity level: 0=important results only, 1=show all, 2=with hexdumps (default: 1)")]
        verbose: Option<i32>,
        #[tool(param)]
        #[schemars(description = "Scan order: 'auto' (default), 'all' for exhaustive, or specific like 'xy','yx','xY' etc.")]
        order: Option<String>,
        #[tool(param)]
        #[schemars(description = "Bits to check, e.g. '1,2,3,4' (default) or '1,2'")]
        bits: Option<String>,
    ) -> Result<String, String> {
        let path = Path::new(&file_path);
        if !path.exists() {
            return Err(format!("File not found: {}", file_path));
        }

        let data = std::fs::read(path).map_err(|e| format!("Cannot read file: {}", e))?;
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
        let image = Image::load_from_bytes(&data, &ext).map_err(|e| format!("Cannot load image: {}", e))?;

        let verbose = verbose.unwrap_or(1);
        let order_str = order.unwrap_or_else(|| "auto".to_string());

        let bits_list: Vec<u32> = if let Some(ref b) = bits {
            b.split(',').filter_map(|s| s.trim().parse().ok()).collect()
        } else {
            vec![1, 2, 3, 4]
        };

        let params = CheckerParams {
            verbose,
            order: order_str,
            bits: bits_list,
            bit_order: None,
            channels: None,
            limit: 256,
            min_str_len: None,
            prime: PrimeMode::None,
            pixel_align: PixelAlignMode::None,
            invert: false,
            shift: 0,
            step: 0,
            ystep: 0,
            strings: StringsMode::First,
            file_detection: true,
            extra_checks: true,
            quiet: true,
        };

        // Suppress colored terminal output for MCP (capture results only)
        let mut checker = Checker::new(&image, params);

        // Redirect stderr during checking to suppress progress output
        let results = checker.check();

        if results.is_empty() {
            return Ok("No steganographic content detected.".to_string());
        }

        let mut output = String::new();
        output.push_str(&format!("Found {} result(s) in {}:\n\n", results.len(), file_path));
        for (i, result) in results.iter().enumerate() {
            output.push_str(&format!("{}. {}\n", i + 1, format_result(result)));
        }

        Ok(output)
    }

    /// Extract hidden data from a specific channel/bit configuration.
    #[tool(description = "Extract hidden data from a specific steganographic channel. Use this after 'analyze' identifies interesting channels. Specify the exact extraction parameters like bits, channels, and order.")]
    fn extract(
        &self,
        #[tool(param)]
        #[schemars(description = "Absolute path to the image file (PNG or BMP)")]
        file_path: String,
        #[tool(param)]
        #[schemars(description = "Number of bits to extract per channel (1-8, default: 1)")]
        bits: Option<u32>,
        #[tool(param)]
        #[schemars(description = "Color channels to extract from, e.g. 'r', 'g', 'b', 'rgb', 'bgr', 'rgba'")]
        channels: Option<String>,
        #[tool(param)]
        #[schemars(description = "Bit order: 'lsb' (default) or 'msb'")]
        bit_order: Option<String>,
        #[tool(param)]
        #[schemars(description = "Scan order: 'xy' (default), 'yx', 'xY', 'bY', etc.")]
        order: Option<String>,
        #[tool(param)]
        #[schemars(description = "Maximum number of bytes to extract (default: 1024)")]
        limit: Option<usize>,
        #[tool(param)]
        #[schemars(description = "Output format: 'text' (default), 'hex', 'raw'")]
        format: Option<String>,
    ) -> Result<String, String> {
        let path = Path::new(&file_path);
        if !path.exists() {
            return Err(format!("File not found: {}", file_path));
        }

        let data = std::fs::read(path).map_err(|e| format!("Cannot read file: {}", e))?;
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
        let image = Image::load_from_bytes(&data, &ext).map_err(|e| format!("Cannot load image: {}", e))?;

        let bo = match bit_order.as_deref() {
            Some("msb") | Some("MSB") => crate::extractor::BitOrder::Msb,
            _ => crate::extractor::BitOrder::Lsb,
        };

        let channel_list = if let Some(ref ch) = channels {
            ch.chars().map(|c| c.to_string()).collect()
        } else {
            vec!["r".to_string(), "g".to_string(), "b".to_string()]
        };

        let params = ExtractParams {
            bits: bits.unwrap_or(1),
            order: order.unwrap_or_else(|| "xy".to_string()),
            bit_order: bo,
            channels: channel_list,
            prime: false,
            shift: 0,
            step: 0,
            ystep: 0,
            limit: limit.unwrap_or(1024),
            invert: false,
            pixel_align: false,
            strip_tail_zeroes: true,
        };

        let mut extractor = crate::extractor::Extractor::new(&image, 0);
        let extracted = extractor.extract(&params);

        if extracted.is_empty() {
            return Ok("No data extracted (all zeroes).".to_string());
        }

        let fmt = format.as_deref().unwrap_or("text");
        let output = match fmt {
            "hex" => {
                let mut hex = String::new();
                for (i, chunk) in extracted.chunks(16).enumerate() {
                    hex.push_str(&format!("{:08x}  ", i * 16));
                    for (j, b) in chunk.iter().enumerate() {
                        hex.push_str(&format!("{:02x} ", b));
                        if j == 7 { hex.push(' '); }
                    }
                    for _ in chunk.len()..16 {
                        hex.push_str("   ");
                    }
                    hex.push_str(" |");
                    for &b in chunk {
                        if (0x20..=0x7e).contains(&b) {
                            hex.push(b as char);
                        } else {
                            hex.push('.');
                        }
                    }
                    hex.push_str("|\n");
                }
                hex
            }
            "raw" => {
                // Return base64 encoded for safe transport
                use std::fmt::Write;
                let mut s = String::new();
                for b in &extracted {
                    write!(s, "{:02x}", b).unwrap();
                }
                s
            }
            _ => {
                // Text format - show as lossy UTF-8 with length info
                let text = String::from_utf8_lossy(&extracted);
                format!("Extracted {} bytes:\n{}", extracted.len(), text)
            }
        };

        Ok(output)
    }

    /// Get information about an image file including dimensions, format, metadata, and chunk structure.
    #[tool(description = "Get detailed information about an image file: dimensions, color type, chunks, metadata, palette info, and byte-level structure.")]
    fn image_info(
        &self,
        #[tool(param)]
        #[schemars(description = "Absolute path to the image file (PNG or BMP)")]
        file_path: String,
    ) -> Result<String, String> {
        let path = Path::new(&file_path);
        if !path.exists() {
            return Err(format!("File not found: {}", file_path));
        }

        let raw = std::fs::read(path).map_err(|e| format!("Cannot read file: {}", e))?;
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
        let image = Image::load_from_bytes(&raw, &ext).map_err(|e| format!("Cannot load image: {}", e))?;

        let mut info = String::new();
        info.push_str(&format!("File: {}\n", file_path));
        info.push_str(&format!("File size: {} bytes\n", raw.len()));
        info.push_str(&format!("Format: {:?}\n", image.format));
        info.push_str(&format!("Dimensions: {}x{}\n", image.width, image.height));
        info.push_str(&format!("Pixels: {}\n", image.pixel_count()));
        info.push_str(&format!("Alpha used: {}\n", image.alpha_used()));
        info.push_str(&format!("Scanlines: {}\n", image.scanlines.len()));

        if let Some(ref hdr) = image.bmp_header {
            info.push_str(&format!("\nBMP Header:\n"));
            info.push_str(&format!("  Bit count: {}\n", hdr.bi_bit_count));
            info.push_str(&format!("  Compression: {}\n", hdr.bi_compression));
            info.push_str(&format!("  Image data size: {}\n", hdr.imagedata_size));
        }

        if !image.chunks.is_empty() {
            info.push_str(&format!("\nPNG Chunks ({}):\n", image.chunks.len()));
            for (i, chunk) in image.chunks.iter().enumerate() {
                info.push_str(&format!("  [{}] {} ({} bytes)", i, chunk.chunk_type, chunk.data.len()));
                if chunk.is_text { info.push_str(" [text]"); }
                if chunk.is_idat { info.push_str(" [idat]"); }
                info.push('\n');
            }
        }

        if !image.metadata.is_empty() {
            info.push_str(&format!("\nMetadata ({}):\n", image.metadata.len()));
            for entry in &image.metadata {
                let val_preview = if entry.value.len() > 80 {
                    format!("{}...", &entry.value[..80])
                } else {
                    entry.value.clone()
                };
                info.push_str(&format!("  {}: {}\n", entry.key, val_preview));
            }
        }

        if !image.extradata.is_empty() {
            info.push_str(&format!("\nExtra data segments: {}\n", image.extradata.len()));
            for (i, extra) in image.extradata.iter().enumerate() {
                info.push_str(&format!("  [{}] {} bytes\n", i, extra.len()));
            }
        }

        // Block size analysis
        let analyzer = crate::analyzer::Analyzer::new(&image);
        let block_info = analyzer.detect_block_size();
        if let Some((bw, bh)) = block_info {
            info.push_str(&format!("\nDetected block size: {}x{}\n", bw, bh));
            info.push_str(&format!("Possible original size: {}x{}\n",
                image.width / bw, image.height / bh));
        }

        Ok(info)
    }

    /// List all available steganographic channels to check for a given image.
    #[tool(description = "List all steganographic channel/bit combinations that will be checked for a given image. Useful for understanding what the 'analyze' tool scans.")]
    fn list_channels(
        &self,
        #[tool(param)]
        #[schemars(description = "Absolute path to the image file (PNG or BMP)")]
        file_path: String,
    ) -> Result<String, String> {
        let path = Path::new(&file_path);
        if !path.exists() {
            return Err(format!("File not found: {}", file_path));
        }

        let raw = std::fs::read(path).map_err(|e| format!("Cannot read file: {}", e))?;
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
        let image = Image::load_from_bytes(&raw, &ext).map_err(|e| format!("Cannot load image: {}", e))?;

        let mut output = String::new();
        output.push_str(&format!("Image: {} ({}x{}, {:?})\n\n", file_path, image.width, image.height, image.format));

        let channels = if image.alpha_used() {
            vec!["r", "g", "b", "a", "rgb", "bgr", "rgba", "abgr"]
        } else {
            vec!["r", "g", "b", "rgb", "bgr"]
        };

        let orders = if image.format == crate::image::ImageFormat::Bmp {
            vec!["bY", "xY"]
        } else {
            vec!["xy"]
        };

        let bits = vec![1u32, 2, 3, 4];
        let bit_orders = vec!["lsb", "msb"];

        output.push_str("Default scan channels:\n");
        for order in &orders {
            for bit in &bits {
                for bo in &bit_orders {
                    if order.contains('b') || order.contains('B') {
                        output.push_str(&format!("  b{},{},{}\n", bit, bo, order));
                    } else {
                        for ch in &channels {
                            output.push_str(&format!("  b{},{},{},{}\n", bit, ch, bo, order));
                        }
                    }
                }
            }
        }

        output.push_str(&format!("\nTotal combinations: {}\n",
            orders.len() * bits.len() * bit_orders.len() *
            if orders.iter().any(|o| o.contains('b')) { 1 } else { channels.len() }
        ));

        Ok(output)
    }
}

// ──────────── ServerHandler ────────────

#[tool(tool_box)]
impl ServerHandler for ZstegMcp {
    fn get_info(&self) -> ServerInfo {
        ServerInfo {
            instructions: Some(
                "zsteg - Steganography analysis tool for PNG and BMP images. \
                Use 'analyze' to scan an image for hidden data, 'extract' to pull out specific channels, \
                'image_info' to examine image structure, and 'list_channels' to see available scan parameters."
                    .into(),
            ),
            capabilities: ServerCapabilities::builder().enable_tools().build(),
            ..Default::default()
        }
    }
}

// ──────────── Helper functions ────────────

fn format_result(result: &CheckResult) -> String {
    match result {
        CheckResult::OneChar(r) => {
            format!("[OneChar] byte=0x{:02x} repeated {} times", r.ch, r.count)
        }
        CheckResult::WholeText(r) => {
            let preview = if r.text.len() > 200 {
                format!("{}...", &r.text[..200])
            } else {
                r.text.clone()
            };
            format!("[WholeText] \"{}\"", preview)
        }
        CheckResult::PartialText(r) => {
            let preview = if r.text.len() > 200 {
                format!("{}...", &r.text[..200])
            } else {
                r.text.clone()
            };
            format!("[PartialText] offset={}: \"{}\"", r.offset, preview)
        }
        CheckResult::UnicodeText(r) => {
            format!("[UnicodeText] \"{}\"", &r.text[..r.text.len().min(200)])
        }
        CheckResult::FileType(r) => {
            format!("[FileType] {}", r.title)
        }
        CheckResult::Camouflage(r) => {
            format!("[Camouflage] hidden_data_len={}{}", r.hidden_data_len,
                r.host_orig_len.map(|l| format!(", host_orig_len={}", l)).unwrap_or_default())
        }
        CheckResult::OpenStego(r) => {
            format!("[OpenStego] v{}, data_len={}, file=\"{}\", compress={}, encrypt={}",
                r.version, r.data_len, r.fname, r.compress, r.encrypt)
        }
        CheckResult::WbStego(r) => {
            let mut s = format!("[WBStego] size={}", r.size);
            if let Some(ref ext) = r.ext {
                s.push_str(&format!(", ext=\"{}\"", ext));
            }
            s.push_str(&format!(", data=\"{}\"", r.data_preview));
            s.push_str(&format!(", even={}", r.even));
            if let Some(ref enc) = r.enc {
                s.push_str(&format!(", enc=\"{}\"", enc));
            }
            s.push_str(&format!(", mix={}", r.mix));
            s
        }
        CheckResult::ZlibData(r) => {
            format!("[ZlibData] offset={}, data_len={}", r.offset, r.data.len())
        }
        CheckResult::SteganographyPng(r) => {
            let mut s = format!("[SteganographyPNG] bitloss={}, secret_size={}", r.bitloss, r.secret_size);
            if !r.secret_type.is_empty() {
                s.push_str(&format!(", type=\"{}\"", r.secret_type));
            }
            if !r.url.is_empty() {
                s.push_str(&format!(", url={}", r.url));
            }
            s
        }
    }
}

/// Start the MCP server using stdio transport
pub async fn run_mcp_server() -> Result<(), Box<dyn std::error::Error>> {
    use rmcp::transport::io::stdio;
    use rmcp::ServiceExt;

    let server = ZstegMcp;
    let service = server.serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}
