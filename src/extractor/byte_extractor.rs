use super::*;
use crate::image::ImageFormat;

impl<'a> Extractor<'a> {
    /// Extract bits from scanline bytes (used for BMP + wbStego)
    pub fn byte_extract(&mut self, params: &ExtractParams) -> Vec<u8> {
        let bidxs = Self::bit_indexes(params.bits);

        if params.prime {
            let sl0_size = self.image.scanlines.first().map(|s| s.size()).unwrap_or(0);
            let max = sl0_size * self.image.height as usize;
            let count = (self.limit as f64 * 8.0 / bidxs.len() as f64).ceil() as usize;
            self.pregenerate_primes(max, count);
        }

        let mut data: Vec<u8> = Vec::new();
        let mut a: Vec<u8> = vec![0; params.shift as usize];

        let iter_coords = self.byte_iterator_coords(params);

        for (x, y) in iter_coords {
            if y as u32 >= self.image.height {
                break;
            }
            let sl = &self.image.scanlines[y as usize];
            if x as usize >= sl.decoded_bytes.len() {
                continue;
            }
            let value = sl.decoded_bytes[x as usize];
            for &bidx in &bidxs {
                a.push((value >> bidx) & 1);
            }

            while a.len() >= 8 {
                let byte = Self::assemble_byte(&mut a, params.bit_order);
                data.push(byte);
                if data.len() >= self.limit {
                    break;
                }
            }
            if data.len() >= self.limit {
                break;
            }
        }

        // Strip trailing zeroes
        if params.strip_tail_zeroes {
            while data.last() == Some(&0) {
                data.pop();
            }
        }

        data
    }

    /// Generate iterator coordinates for byte extraction
    fn byte_iterator_coords(&self, params: &ExtractParams) -> Vec<(i32, i32)> {
        let order = if params.order == "auto" {
            if self.image.format == ImageFormat::Bmp { "bY" } else { "by" }
        } else {
            &params.order
        };

        let sl0 = self.image.scanlines.first().unwrap();
        let x_max = sl0.decoded_bytes.len() as i32 - 1;
        let y_max = self.image.height as i32 - 1;

        // step=0 means default step of 1
        let step = if params.step == 0 { 1 } else { params.step };
        let ystep_val = if params.ystep == 0 { 1 } else { params.ystep };

        let (x0, x1, xstep) = if order.contains('b') {
            (0, x_max, step as i32)
        } else {
            (x_max, 0, -(step as i32))
        };

        let (y0, y1, ystep) = if order.contains('y') {
            (0, y_max, ystep_val as i32)
        } else {
            (y_max, 0, -(ystep_val as i32))
        };

        let mut coords = Vec::new();
        let row_first = order.chars().next().unwrap_or('b').to_ascii_lowercase() == 'b';
        let mut idx = 0usize;

        if row_first {
            let mut y = y0;
            loop {
                let mut x = x0;
                loop {
                    if !params.prime || self.is_prime(idx) {
                        coords.push((x, y));
                    }
                    idx += 1;
                    if (xstep > 0 && x >= x1) || (xstep < 0 && x <= x1) { break; }
                    x += xstep;
                }
                if (ystep > 0 && y >= y1) || (ystep < 0 && y <= y1) { break; }
                y += ystep;
            }
        } else {
            let mut x = x0;
            loop {
                let mut y = y0;
                loop {
                    if !params.prime || self.is_prime(idx) {
                        coords.push((x, y));
                    }
                    idx += 1;
                    if (ystep > 0 && y >= y1) || (ystep < 0 && y <= y1) { break; }
                    y += ystep;
                }
                if (xstep > 0 && x >= x1) || (xstep < 0 && x <= x1) { break; }
                x += xstep;
            }
        }

        coords
    }

    pub fn assemble_byte(a: &mut Vec<u8>, bit_order: BitOrder) -> u8 {
        let mut byte = 0u8;
        match bit_order {
            BitOrder::Msb => {
                for i in 0..8 {
                    byte |= a.remove(0) << i;
                }
            }
            BitOrder::Lsb => {
                for i in 0..8 {
                    byte |= a.remove(0) << (7 - i);
                }
            }
        }
        byte
    }
}
