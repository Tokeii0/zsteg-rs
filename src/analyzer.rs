use crate::image::Image;
use colored::Colorize;

pub struct Analyzer<'a> {
    image: &'a Image,
}

impl<'a> Analyzer<'a> {
    pub fn new(image: &'a Image) -> Self {
        Self { image }
    }

    pub fn analyze(&self) {
        if let Some(bs) = self.detect_block_size() {
            println!("{}", format!("[!] possible image block size is {}x{}, downscaling may be necessary", bs.0, bs.1).yellow());
        }
    }

    fn check_block_size(&self, dx: u32, dy: u32, x0: u32, y0: u32) -> bool {
        let c0 = self.image.get_pixel(x0, y0);
        for y in y0..y0 + dy {
            for x in x0..x0 + dx {
                if x >= self.image.width || y >= self.image.height {
                    return false;
                }
                if self.image.get_pixel(x, y) != c0 {
                    return false;
                }
            }
        }
        true
    }

    pub fn detect_block_size(&self) -> Option<(u32, u32)> {
        let c0 = self.image.get_pixel(0, 0);
        let mut dx = 1u32;
        let mut dy = 1u32;

        while dx < self.image.width && self.image.get_pixel(dx, 0) == c0 {
            dx += 1;
        }
        while dy < self.image.height && self.image.get_pixel(0, dy) == c0 {
            dy += 1;
        }

        if dx < 2 && dy < 2 {
            return None;
        }

        if (dx == 1 || dx == self.image.width) && (dy == 1 || dy == self.image.height) {
            return None;
        }

        // Check 3x3 block
        let max_y = (dy * 3).min(self.image.height - 1);
        let max_x = (dx * 3).min(self.image.width - 1);

        let mut y = 0;
        while y <= max_y {
            let mut x = 0;
            while x <= max_x {
                if !self.check_block_size(dx, dy, x, y) {
                    return None;
                }
                x += dx;
            }
            y += dy;
        }

        Some((dx, dy))
    }
}
