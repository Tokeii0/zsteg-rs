use super::*;
use crate::image::ImageFormat;

impl<'a> Extractor<'a> {
    /// Extract bits from pixel colors
    pub fn color_extract(&mut self, params: &ExtractParams) -> Vec<u8> {
        let channels = &params.channels;

        // Build channel-mask pairs: (channel_char, bit_indexes)
        let ch_masks: Vec<(char, Vec<u32>)> = self.parse_channel_masks(channels, params.bits);

        // Total number of bits per pixel
        let nbits: usize = ch_masks.iter().map(|(_, idxs)| idxs.len()).sum();

        if params.prime {
            let max = (self.image.width * self.image.height) as usize;
            let count = (self.limit as f64 * 8.0 / nbits as f64).ceil() as usize;
            self.pregenerate_primes(max, count);
        }

        let mut data: Vec<u8> = Vec::new();
        let mut a: Vec<u8> = vec![0; params.shift as usize];

        let iter_coords = self.coord_iterator_coords(params);

        'outer: for (x, y) in iter_coords {
            let color = self.image.get_pixel(x as u32, y as u32);

            for (ch, bidxs) in &ch_masks {
                let effective_bidxs = if params.pixel_align && a.len() + bidxs.len() > 8 {
                    // Ruby: bidxs = bidxs[a.size-8..]
                    // We need to skip enough from the front so that a.len() + remaining <= 8
                    let skip = (a.len() + bidxs.len()).saturating_sub(8);
                    if skip < bidxs.len() {
                        &bidxs[skip..]
                    } else {
                        &bidxs[..0]
                    }
                } else {
                    &bidxs[..]
                };

                let value = color.channel(*ch);
                for &bidx in effective_bidxs {
                    a.push((value >> bidx) & 1);
                }
            }

            while a.len() >= 8 {
                let byte = Self::assemble_byte(&mut a, params.bit_order);
                data.push(byte);
                if data.len() >= self.limit {
                    break 'outer;
                }
                if params.pixel_align && a.len() < 8 {
                    a.clear();
                }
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

    /// Parse channel specifications into (channel_char, bit_indexes) pairs
    fn parse_channel_masks(&self, channels: &[String], bits: u32) -> Vec<(char, Vec<u32>)> {
        let mut ch_masks = Vec::new();

        if channels.is_empty() {
            return ch_masks;
        }

        let first = &channels[0];

        if first.len() == 1 {
            // Single char channels like ['r', 'g', 'b']
            for c in channels {
                let ch = c.chars().next().unwrap();
                ch_masks.push((ch, Self::bit_indexes(bits)));
            }
        } else if first.len() == 2 && first.chars().nth(1).map(|c| c.is_ascii_digit()).unwrap_or(false) {
            // Channel with bit count like ['r3', 'g2', 'b3']
            for c in channels {
                let ch = c.chars().next().unwrap();
                let b: u32 = c[1..].parse().unwrap_or(1);
                ch_masks.push((ch, Self::bit_indexes(b)));
            }
        } else {
            // Combined channels like ['rgb'] or ['bgr']
            let s = &channels[0];
            if s.chars().all(|c| "rgba".contains(c)) {
                for ch in s.chars() {
                    ch_masks.push((ch, Self::bit_indexes(bits)));
                }
            }
        }

        ch_masks
    }

    /// Generate iterator coordinates for color extraction
    fn coord_iterator_coords(&self, params: &ExtractParams) -> Vec<(i32, i32)> {
        let order = if params.order == "auto" {
            if self.image.format == ImageFormat::Bmp { "xY" } else { "xy" }
        } else {
            &params.order
        };

        let w = self.image.width as i32;
        let h = self.image.height as i32;

        // step=0 means default step of 1
        let step = if params.step == 0 { 1 } else { params.step };
        let ystep_val = if params.ystep == 0 { 1 } else { params.ystep };

        let (x0, x1, xstep) = if order.contains('x') {
            (0, w - 1, step as i32)
        } else {
            (w - 1, 0, -(step as i32))
        };

        let (y0, y1, ystep) = if order.contains('y') {
            (0, h - 1, ystep_val as i32)
        } else {
            (h - 1, 0, -(ystep_val as i32))
        };

        let mut coords = Vec::new();
        let x_first = order.chars().next().unwrap_or('x').to_ascii_lowercase() == 'x';
        let mut idx = 0usize;

        if x_first {
            // Row iterator (natural)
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
            // Column iterator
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
}
