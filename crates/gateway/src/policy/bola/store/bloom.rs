//! Bloom filters: their size and bits, and the objects a user owns.

/// Bloom hash functions.
const BLOOM_K: u64 = 4;

/// Bits of one Bloom filter for `capacity` ids: ~10 bits per id, a power of two.
pub fn bloom_bits(capacity: usize) -> usize {
    (capacity.max(1) * 10).next_power_of_two().max(64)
}

/// The bit positions of `h` in a filter of `bits` bits (double hashing).
fn bloom_indices(h: u64, bits: usize) -> impl Iterator<Item = usize> {
    let (a, b) = (h & 0xffff_ffff, (h >> 32) | 1);
    (0..BLOOM_K).map(move |i| (a.wrapping_add(i.wrapping_mul(b)) % bits as u64) as usize)
}

/// Whether `h` may be in the filter `f` (an empty filter holds nothing).
fn bloom_has(f: &[u64], h: u64) -> bool {
    !f.is_empty() && bloom_indices(h, f.len() * 64).all(|i| f[i / 64] & (1 << (i % 64)) != 0)
}

/// Adds `h` to the filter `f`; returns whether it was (seemingly) there already.
pub(super) fn bloom_add(f: &mut [u64], h: u64) -> bool {
    let mut had = true;
    for i in bloom_indices(h, f.len() * 64) {
        let (w, bit) = (i / 64, 1u64 << (i % 64));
        had &= f[w] & bit != 0;
        f[w] |= bit;
    }
    had
}

/// Two generations of a Bloom filter over a user's owned object hashes. The previous
/// generation is allocated only when the first one fills up.
#[derive(Debug, Clone, PartialEq)]
pub struct Owned {
    pub cur: Vec<u64>,
    /// Empty until `cur` first fills up.
    pub prev: Vec<u64>,
    /// Ids added to `cur`.
    pub n: u32,
}

impl Owned {
    pub fn new(bits: usize) -> Self {
        Self {
            cur: vec![0; bits / 64],
            prev: Vec::new(),
            n: 0,
        }
    }

    pub fn contains(&self, h: u64) -> bool {
        bloom_has(&self.cur, h) || bloom_has(&self.prev, h)
    }

    /// Adds `h`; a full generation (`capacity` ids) becomes the previous one. Returns
    /// whether it took room in the current generation (it wasn't there yet).
    pub fn insert(&mut self, h: u64, capacity: usize) -> bool {
        if bloom_has(&self.cur, h) {
            return false;
        }
        if self.n as usize >= capacity {
            let words = self.cur.len();
            self.prev = std::mem::replace(&mut self.cur, vec![0; words]);
            self.n = 0;
        }
        bloom_add(&mut self.cur, h);
        self.n += 1;
        true
    }
}
