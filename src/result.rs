use colored::Colorize;
use std::fmt;

/// All possible result types from steganography checks
#[derive(Debug, Clone)]
pub enum CheckResult {
    OneChar(OneChar),
    WholeText(TextResult),
    PartialText(TextResult),
    UnicodeText(TextResult),
    FileType(FileTypeResult),
    Camouflage(CamouflageResult),
    OpenStego(OpenStegoResult),
    WbStego(WbStegoResult),
    ZlibData(ZlibResult),
    SteganographyPng(SteganographyPngResult),
}

impl fmt::Display for CheckResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CheckResult::OneChar(r) => write!(f, "{}", r),
            CheckResult::WholeText(r) => write!(f, "{}", r),
            CheckResult::PartialText(r) => write!(f, "{}", r),
            CheckResult::UnicodeText(r) => write!(f, "{}", r),
            CheckResult::FileType(r) => write!(f, "{}", r),
            CheckResult::Camouflage(r) => write!(f, "{}", r),
            CheckResult::OpenStego(r) => write!(f, "{}", r),
            CheckResult::WbStego(r) => write!(f, "{}", r),
            CheckResult::ZlibData(r) => write!(f, "{}", r),
            CheckResult::SteganographyPng(r) => write!(f, "{}", r),
        }
    }
}

impl CheckResult {
    pub fn is_one_char(&self) -> bool {
        matches!(self, CheckResult::OneChar(_))
    }

    pub fn is_whole_text(&self) -> bool {
        matches!(self, CheckResult::WholeText(_))
    }
}

#[derive(Debug, Clone)]
pub struct OneChar {
    pub ch: u8,
    pub count: usize,
}

impl fmt::Display for OneChar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ch_repr = if self.ch >= 0x20 && self.ch < 0x7f {
            format!("'{}'", self.ch as char)
        } else {
            format!("0x{:02x}", self.ch)
        };
        write!(f, "{}", format!("[{} repeated {} times]", ch_repr, self.count).dimmed())
    }
}

#[derive(Debug, Clone)]
pub struct TextResult {
    pub text: String,
    pub offset: usize,
    pub kind: TextKind,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TextKind {
    Whole,
    Partial,
    Unicode,
}

impl fmt::Display for TextResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let prefix = match self.kind {
            TextKind::Unicode => "utf8: ",
            _ => "text: ",
        };

        let text_display = if self.text.len() > 100 {
            format!("{:?}...", &self.text[..100])
        } else {
            format!("{:?}", self.text)
        };

        if self.offset == 0 || self.kind == TextKind::Whole {
            write!(f, "{}{}", prefix.dimmed(), text_display.bright_red())
        } else {
            write!(f, "{}{}", prefix.dimmed(), text_display)
        }
    }
}

#[derive(Debug, Clone)]
pub struct FileTypeResult {
    pub title: String,
    pub data_preview: Vec<u8>,
}

impl fmt::Display for FileTypeResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", "file: ".dimmed(), self.title.yellow())
    }
}

#[derive(Debug, Clone)]
pub struct CamouflageResult {
    pub hidden_data_len: u32,
    pub host_orig_len: Option<u32>,
}

impl fmt::Display for CamouflageResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = if let Some(hol) = self.host_orig_len {
            format!("Camouflage(hidden_data_len={}, host_orig_len={})", self.hidden_data_len, hol)
        } else {
            format!("Camouflage(hidden_data_len={})", self.hidden_data_len)
        };
        write!(f, "{}", s.bright_red())
    }
}

#[derive(Debug, Clone)]
pub struct OpenStegoResult {
    pub version: u8,
    pub data_len: u32,
    pub channel_bits: u16,
    pub fname_len: u16,
    pub compress: u8,
    pub encrypt: u8,
    pub fname: String,
}

impl fmt::Display for OpenStegoResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", format!(
            "OpenStego(version={}, data_len={}, channel_bits={}, fname={:?}, compress={}, encrypt={})",
            self.version, self.data_len, self.channel_bits,
            self.fname, self.compress, self.encrypt
        ).bright_red())
    }
}

#[derive(Debug, Clone)]
pub struct WbStegoResult {
    pub size: u32,
    pub ext: Option<String>,
    pub data_preview: String,
    pub even: bool,
    pub enc: Option<String>,
    pub mix: bool,
    pub valid_ext: bool,
}

impl fmt::Display for WbStegoResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts = vec![format!("size={}", self.size)];
        if let Some(ref ext) = self.ext {
            parts.push(format!("ext={:?}", ext));
        }
        if !self.data_preview.is_empty() {
            parts.push(format!("data={:?}", self.data_preview));
        }
        if self.even {
            parts.push("even=true".into());
        }
        if let Some(ref enc) = self.enc {
            parts.push(format!("enc={:?}", enc));
        }
        if self.mix {
            parts.push("mix=true".into());
        }
        let s = format!("wbStego({})", parts.join(", "));
        if self.valid_ext || self.ext.is_none() {
            write!(f, "{}", s.bright_red())
        } else {
            write!(f, "{}", s.dimmed())
        }
    }
}

#[derive(Debug, Clone)]
pub struct ZlibResult {
    pub data: Vec<u8>,
    pub offset: usize,
}

impl fmt::Display for ZlibResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let preview = if self.data.len() > 100 {
            format!("{:?}...", &self.data[..100])
        } else {
            format!("{:?}", self.data)
        };
        write!(f, "zlib: data={}, offset={}, size={}", preview.bright_red(), self.offset, self.data.len())
    }
}

#[derive(Debug, Clone)]
pub struct SteganographyPngResult {
    pub bitloss: u8,
    pub secret_size: u32,
    pub secret_type: String,
    pub url: String,
}

impl fmt::Display for SteganographyPngResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", format!(
            "SteganographyPNG(bitloss={}, secret_size={}, secret_type={:?}, url={})",
            self.bitloss, self.secret_size, self.secret_type, self.url
        ).bright_red())
    }
}
