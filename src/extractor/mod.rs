pub mod byte_extractor;
pub mod color_extractor;

use crate::image::Image;
use std::collections::HashSet;

pub struct Extractor<'a> {
    pub image: &'a Image,
    pub verbose: i32,
    pub limit: usize,
    primes: HashSet<usize>,
}

/// Parameters for extraction
#[derive(Debug, Clone)]
pub struct ExtractParams {
    pub bits: u32,
    pub order: String,
    pub bit_order: BitOrder,
    pub channels: Vec<String>,
    pub prime: bool,
    pub shift: u32,
    pub step: u32,
    pub ystep: u32,
    pub limit: usize,
    pub invert: bool,
    pub pixel_align: bool,
    pub strip_tail_zeroes: bool,
}

impl Default for ExtractParams {
    fn default() -> Self {
        Self {
            bits: 1,
            order: "auto".into(),
            bit_order: BitOrder::Lsb,
            channels: vec!["rgb".into()],
            prime: false,
            shift: 0,
            step: 1,
            ystep: 1,
            limit: 256,
            invert: false,
            pixel_align: false,
            strip_tail_zeroes: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitOrder {
    Lsb,
    Msb,
}

impl<'a> Extractor<'a> {
    pub fn new(image: &'a Image, verbose: i32) -> Self {
        Self {
            image,
            verbose,
            limit: 256,
            primes: HashSet::new(),
        }
    }

    pub fn extract(&mut self, params: &ExtractParams) -> Vec<u8> {
        self.limit = if params.limit == 0 { usize::MAX } else { params.limit };

        let order = &params.order;
        if order.contains('b') || order.contains('B') {
            self.byte_extract(params)
        } else {
            self.color_extract(params)
        }
    }

    pub fn pregenerate_primes(&mut self, max: usize, count: usize) {
        if self.primes.len() >= count {
            return;
        }
        // Simple sieve
        let mut is_prime = vec![true; max + 1];
        if max >= 1 { is_prime[0] = false; }
        if max >= 2 { is_prime[1] = false; }
        let mut i = 2;
        while i * i <= max {
            if is_prime[i] {
                let mut j = i * i;
                while j <= max {
                    is_prime[j] = false;
                    j += i;
                }
            }
            i += 1;
        }
        self.primes.clear();
        for (i, &is_p) in is_prime.iter().enumerate() {
            if is_p {
                self.primes.insert(i);
                if self.primes.len() >= count {
                    break;
                }
            }
        }
    }

    pub fn bit_indexes(bits: u32) -> Vec<u32> {
        if (1..=8).contains(&bits) {
            // Number of bits: 1 => [0], 2 => [1,0], ..., 8 => [7,6,5,4,3,2,1,0]
            (0..bits).rev().collect()
        } else {
            // Mask
            let mask = bits & 0xff;
            let mut r = Vec::new();
            for i in 0..8u32 {
                if (mask >> i) & 1 == 1 {
                    r.push(i);
                }
            }
            r.reverse();
            r
        }
    }

    fn is_prime(&self, idx: usize) -> bool {
        self.primes.contains(&idx)
    }
}
