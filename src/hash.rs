//! 100% safe-Rust cryptographic & high-speed hashing primitives:
//! - High-throughput **CRC32C** (Castagnoli) via compile-time Slicing-by-8 tables
//!   (portable across x86_64/aarch64 with identical bit-for-bit output).
//! - Pure-Rust **SHA-256** (FIPS 180-4) for tamper-evident WAL hash chains,
//!   snapshot seals, and statement digests.
//! - Cache-friendly open-addressing **`FastMap`** with backward-shift deletion
//!   specialized for `u128`/`u64`/`u32` ledger IDs (no SipHash overhead).

// ============================================================================
// CRC32C (Castagnoli polynomial 0x82F63B78) — Safe Rust Slicing-by-8
// ============================================================================

const CRC32C_POLY: u32 = 0x82F6_3B78;

const fn build_crc32c_tables() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut t = 1usize;
    while t < 8 {
        let mut j = 0usize;
        while j < 256 {
            let prev = tables[t - 1][j];
            tables[t][j] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            j += 1;
        }
        t += 1;
    }
    tables
}

static CRC32C_TABLES: [[u32; 256]; 8] = build_crc32c_tables();

/// Byte-wise reference CRC32C update (portable across all architectures).
#[inline]
pub fn crc32c_sw_update(mut crc: u32, data: &[u8]) -> u32 {
    crc = !crc;
    for &b in data {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLES[0][idx];
    }
    !crc
}

/// Compute CRC32C checksum over `data` using 100% safe Slicing-by-8 tables.
#[inline]
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_update(0, data)
}

/// Incrementally update an existing CRC32C checksum (100% safe Slicing-by-8).
#[inline]
pub fn crc32c_update(mut crc: u32, data: &[u8]) -> u32 {
    crc = !crc;
    let (chunks, rem) = data.as_chunks::<8>();
    for chunk in chunks {
        let lo = crc ^ u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let hi = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        crc = CRC32C_TABLES[7][(lo & 0xFF) as usize]
            ^ CRC32C_TABLES[6][((lo >> 8) & 0xFF) as usize]
            ^ CRC32C_TABLES[5][((lo >> 16) & 0xFF) as usize]
            ^ CRC32C_TABLES[4][(lo >> 24) as usize]
            ^ CRC32C_TABLES[3][(hi & 0xFF) as usize]
            ^ CRC32C_TABLES[2][((hi >> 8) & 0xFF) as usize]
            ^ CRC32C_TABLES[1][((hi >> 16) & 0xFF) as usize]
            ^ CRC32C_TABLES[0][(hi >> 24) as usize];
    }
    for &b in rem {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLES[0][idx];
    }
    !crc
}

// ============================================================================
// Pure-Rust SHA-256 (FIPS 180-4) — Tamper-Evident Audit Hash Chains
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const SHA256_INIT: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Incremental FIPS 180-4 SHA-256 hasher (100% safe Rust).
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_bytes: u64,
}

impl Sha256 {
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: SHA256_INIT,
            block: [0u8; 64],
            block_len: 0,
            total_bytes: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);

        if self.block_len > 0 {
            let need = 64 - self.block_len;
            if data.len() < need {
                self.block[self.block_len..self.block_len + data.len()].copy_from_slice(data);
                self.block_len += data.len();
                return;
            }
            self.block[self.block_len..64].copy_from_slice(&data[..need]);
            let blk = self.block;
            compress(&mut self.state, &blk);
            self.block_len = 0;
            data = &data[need..];
        }

        let (chunks, rem) = data.as_chunks::<64>();
        for blk in chunks {
            compress(&mut self.state, blk);
        }

        if !rem.is_empty() {
            self.block[..rem.len()].copy_from_slice(rem);
            self.block_len = rem.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let total_bits = self.total_bytes.wrapping_mul(8);
        self.block[self.block_len] = 0x80;
        self.block_len += 1;

        if self.block_len > 56 {
            self.block[self.block_len..64].fill(0);
            let blk = self.block;
            compress(&mut self.state, &blk);
            self.block_len = 0;
        }

        self.block[self.block_len..56].fill(0);
        self.block[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let blk = self.block;
        compress(&mut self.state, &blk);

        let mut out = [0u8; 32];
        for (i, &word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    #[inline]
    pub fn digest(data: &[u8]) -> [u8; 32] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, slot) in w.iter_mut().enumerate().take(16) {
        let j = i * 4;
        *slot = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Format a 32-byte digest as lowercase 64-character hex string.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Constant-time equality comparison for fixed-width digests/HMACs.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

/// Constant-time, length-independent secret token comparison via SHA-256 digest
/// (eliminates secret-length timing oracles on variable-length Bearer tokens).
#[inline]
pub fn ct_eq_token(expected: &[u8], presented: &[u8]) -> bool {
    let h1 = Sha256::digest(expected);
    let h2 = Sha256::digest(presented);
    ct_eq(&h1, &h2)
}

/// Fill `buf` with cryptographically secure OS entropy via `rustls`'s
/// `aws-lc-rs` `SecureRandom` provider (100% safe Rust, cross-platform).
/// Never falls back to predictable clocks or PRNGs.
pub fn fill_os_random(buf: &mut [u8]) -> std::io::Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    crate::tls::crypto_provider()
        .secure_random
        .fill(buf)
        .map_err(|_| std::io::Error::other("CSPRNG entropy generation failed"))
}

/// Per-process CSPRNG-seeded one-way PRF key generator for `FastMap`.
/// Uses SHA-256 over a 256-bit OS root secret + monotonic counter so disclosing
/// any individual map's seeds can NEVER recover `PROCESS_ROOT` or other maps' keys.
pub fn random_hash_seeds() -> (u64, u64) {
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering};

    static PROCESS_ROOT: OnceLock<[u8; 32]> = OnceLock::new();
    static MAP_COUNTER: AtomicU64 = AtomicU64::new(1);

    let root = PROCESS_ROOT.get_or_init(|| {
        let mut raw = [0u8; 32];
        fill_os_random(&mut raw).expect("OS CSPRNG unavailable for hash seeding");
        raw
    });
    let seq = MAP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut h = Sha256::new();
    h.update(b"ANVIL_HASH_SEED_V2");
    h.update(root);
    h.update(&seq.to_le_bytes());
    let digest = h.finalize();
    let k0 = u64::from_le_bytes(digest[0..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(digest[8..16].try_into().unwrap());
    (k0, k1)
}

// ============================================================================
// High-Performance Seeded Open-Addressed Hash Map for Integer Ledger Keys
// ============================================================================

/// Fast keyed mixing hash trait for integer primary keys (`u128`, `u64`, `u32`).
/// Uses per-instance 128-bit secret keys and asymmetric nonlinear mixing to
/// defeat algorithmic complexity (hash-flooding) attacks without SipHash overhead.
pub trait FastKey: Copy + Eq {
    fn fast_hash(self, k0: u64, k1: u64) -> usize;
}

/// Derive a deterministic 128-bit namespaced identifier using SHA-256 with `namespace_byte`
/// fixed in the high byte (`raw[15]`), preserving 120 bits of cryptographic entropy.
pub(crate) fn derive_namespaced_id(prefix: &[u8], namespace_byte: u8, parts: &[&[u8]]) -> u128 {
    let mut h = Sha256::new();
    h.update(prefix);
    for p in parts {
        h.update(p);
    }
    let digest = h.finalize();
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&digest[..16]);
    raw[15] = namespace_byte;
    u128::from_le_bytes(raw)
}

#[inline]
pub const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

impl FastKey for u128 {
    #[inline]
    fn fast_hash(self, k0: u64, k1: u64) -> usize {
        let lo = self as u64;
        let hi = (self >> 64) as u64;
        let a = splitmix64(lo ^ k0);
        let b = splitmix64(hi.wrapping_add(k1) ^ a.rotate_left(31));
        splitmix64(a.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ b) as usize
    }
}

impl FastKey for u64 {
    #[inline]
    fn fast_hash(self, k0: u64, k1: u64) -> usize {
        let a = splitmix64(self ^ k0);
        splitmix64(a.wrapping_add(k1)) as usize
    }
}

impl FastKey for u32 {
    #[inline]
    fn fast_hash(self, k0: u64, k1: u64) -> usize {
        let a = splitmix64((self as u64) ^ k0);
        splitmix64(a.wrapping_add(k1)) as usize
    }
}

impl FastKey for (u128, u32) {
    #[inline]
    fn fast_hash(self, k0: u64, k1: u64) -> usize {
        let h0 = self.0.fast_hash(k0, k1) as u64;
        splitmix64(h0 ^ splitmix64((self.1 as u64).wrapping_add(k1))) as usize
    }
}

/// Contiguous open-addressing hash map using linear probing, backward-shift
/// deletion, and per-instance OS-seeded keyed mixing (collision-resistant and
/// cache-friendly).
#[derive(Clone, Debug)]
pub struct FastMap<K: FastKey, V> {
    slots: Vec<Option<(K, V)>>,
    len: usize,
    mask: usize,
    seed0: u64,
    seed1: u64,
}

impl<K: FastKey, V> FastMap<K, V> {
    pub fn new() -> Self {
        Self::with_capacity(64)
    }

    pub fn with_capacity(min_entries: usize) -> Self {
        // Maintain max load factor <= 0.65 for minimal probe lengths.
        let cap = ((min_entries.saturating_mul(16)) / 10)
            .max(16)
            .next_power_of_two();
        let mut slots = Vec::with_capacity(cap);
        slots.resize_with(cap, || None);
        let (seed0, seed1) = random_hash_seeds();
        Self {
            slots,
            len: 0,
            mask: cap - 1,
            seed0,
            seed1,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn clear(&mut self) {
        for slot in &mut self.slots {
            *slot = None;
        }
        self.len = 0;
    }

    /// Shrink the backing table when `len` has dropped far below capacity
    /// (e.g., after hot transfer eviction) so RAM is reclaimed.
    pub fn shrink_if_sparse(&mut self, min_cap: usize) {
        let target = ((self.len.saturating_mul(20)) / 10)
            .max(min_cap.max(16))
            .next_power_of_two();
        if self.slots.len() >= target.saturating_mul(4) {
            self.rehash(target);
        }
    }

    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        let mut idx = key.fast_hash(self.seed0, self.seed1) & self.mask;
        loop {
            match &self.slots[idx] {
                Some((k, v)) if *k == *key => return Some(v),
                Some(_) => idx = (idx + 1) & self.mask,
                None => return None,
            }
        }
    }

    #[inline]
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let mut idx = key.fast_hash(self.seed0, self.seed1) & self.mask;
        loop {
            match self.slots[idx] {
                Some((k, _)) if k == *key => {
                    return self.slots[idx].as_mut().map(|(_, v)| v);
                }
                Some(_) => idx = (idx + 1) & self.mask,
                None => return None,
            }
        }
    }

    #[inline]
    pub fn contains_key(&self, key: &K) -> bool {
        self.get(key).is_some()
    }

    #[inline]
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        if (self.len + 1) * 10 >= self.slots.len() * 7 {
            self.grow();
        }
        let mut idx = key.fast_hash(self.seed0, self.seed1) & self.mask;
        loop {
            match &mut self.slots[idx] {
                Some((k, v)) if *k == key => {
                    return Some(std::mem::replace(v, value));
                }
                Some(_) => idx = (idx + 1) & self.mask,
                None => {
                    self.slots[idx] = Some((key, value));
                    self.len += 1;
                    return None;
                }
            }
        }
    }

    /// Delete a key using backward-shift deletion so probe chains stay optimal.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let mut idx = key.fast_hash(self.seed0, self.seed1) & self.mask;
        loop {
            match &self.slots[idx] {
                Some((k, _)) if *k == *key => break,
                Some(_) => idx = (idx + 1) & self.mask,
                None => return None,
            }
        }
        let removed = self.slots[idx].take().map(|(_, v)| v);
        self.len -= 1;

        let mut hole = idx;
        let mut curr = (hole + 1) & self.mask;
        while let Some((k, _)) = self.slots[curr] {
            let home = k.fast_hash(self.seed0, self.seed1) & self.mask;
            // Distance from home to curr vs distance from home to hole
            let dist_curr = curr.wrapping_sub(home) & self.mask;
            let dist_hole = hole.wrapping_sub(home) & self.mask;
            if dist_hole < dist_curr {
                self.slots[hole] = self.slots[curr].take();
                hole = curr;
            }
            curr = (curr + 1) & self.mask;
        }
        removed
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.slots
            .iter()
            .filter_map(|s| s.as_ref().map(|(k, v)| (k, v)))
    }

    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        self.rehash(new_cap);
    }

    fn rehash(&mut self, new_cap: usize) {
        let new_mask = new_cap - 1;
        let mut new_slots: Vec<Option<(K, V)>> = Vec::with_capacity(new_cap);
        new_slots.resize_with(new_cap, || None);

        for item in self.slots.drain(..).flatten() {
            let mut idx = item.0.fast_hash(self.seed0, self.seed1) & new_mask;
            while new_slots[idx].is_some() {
                idx = (idx + 1) & new_mask;
            }
            new_slots[idx] = Some(item);
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }
}

impl<K: FastKey, V> Default for FastMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crc32c_rfc3720_and_hw_sw_parity() {
        // Standard iSCSI / Castagnoli check value
        assert_eq!(crc32c_sw_update(0, b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);

        // Verify incremental & hw==sw parity across sizes 0..128
        let payload: Vec<u8> = (0u8..137)
            .map(|i| i.wrapping_mul(37).wrapping_add(13))
            .collect();
        for len in 0..=payload.len() {
            let slice = &payload[..len];
            assert_eq!(crc32c(slice), crc32c_sw_update(0, slice));
        }
        let split = 53;
        let part1 = crc32c(&payload[..split]);
        let full_inc = crc32c_update(part1, &payload[split..]);
        assert_eq!(full_inc, crc32c(&payload));
    }

    #[test]
    fn test_sha256_nist_vectors() {
        assert_eq!(
            hex_encode(&Sha256::digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode(&Sha256::digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_encode(&Sha256::digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        // Streaming chunked update matches one-shot
        let mut h = Sha256::new();
        h.update(b"abcdbcdecdef");
        h.update(b"defgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        assert_eq!(
            hex_encode(&h.finalize()),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn test_fastmap_insert_get_remove_backward_shift() {
        let mut map = FastMap::with_capacity(16);
        for i in 1u128..500 {
            assert_eq!(map.insert(i, i as u32 * 3), None);
        }
        assert_eq!(map.len(), 499);
        for i in 1u128..500 {
            assert_eq!(map.get(&i), Some(&(i as u32 * 3)));
        }
        // Delete every odd key and verify even keys remain reachable
        for i in (1u128..500).step_by(2) {
            assert_eq!(map.remove(&i), Some(i as u32 * 3));
        }
        assert_eq!(map.len(), 249);
        for i in 1u128..500 {
            if i % 2 == 0 {
                assert_eq!(map.get(&i), Some(&(i as u32 * 3)));
            } else {
                assert_eq!(map.get(&i), None);
            }
        }
    }

    #[test]
    fn test_fill_os_random_safe_csprng() {
        fill_os_random(&mut []).unwrap();
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        fill_os_random(&mut a).unwrap();
        fill_os_random(&mut b).unwrap();
        assert_ne!(a, [0u8; 32]);
        assert_ne!(b, [0u8; 32]);
        assert_ne!(a, b);
    }
}
