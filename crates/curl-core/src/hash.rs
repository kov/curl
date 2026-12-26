//! The hashes HTTP Digest is computed with: MD5, SHA-256 and
//! SHA-512/256, as C's built-in implementations compute them
//! (`lib/md5.c`, `lib/sha256.c`, `lib/curl_sha512_256.c`). Each keeps a
//! fixed state and allocates nothing.

use std::ops::{BitAnd, BitOr, BitXor, Not};

use curl_alloc::{OutOfMemory, TryVec as _};

/// A hash, fed in pieces.
pub(crate) trait Hash: Default {
    /// The digest's length in bytes.
    const LEN: usize;
    fn update(&mut self, bytes: &[u8]);
    /// The digest, in its first `LEN` bytes.
    fn finish(self) -> [u8; 32];
}

/// Bytes gathered into blocks of `N`, and how many there were.
#[derive(Clone)]
struct Blocks<const N: usize> {
    block: [u8; N],
    filled: usize,
    total: u128,
}

impl<const N: usize> Default for Blocks<N> {
    fn default() -> Self {
        Blocks {
            block: [0; N],
            filled: 0,
            total: 0,
        }
    }
}

impl<const N: usize> Blocks<N> {
    /// Feed `bytes`, handing each full block to `compress`.
    fn feed(&mut self, mut bytes: &[u8], mut compress: impl FnMut(&[u8; N])) {
        self.total += bytes.len() as u128;
        while !bytes.is_empty() {
            let take = (N - self.filled).min(bytes.len());
            self.block[self.filled..self.filled + take].copy_from_slice(&bytes[..take]);
            self.filled += take;
            bytes = &bytes[take..];
            if self.filled == N {
                compress(&self.block);
                self.filled = 0;
            }
        }
    }

    /// The padding: a one bit, zeros, and the length in bits in its last
    /// `len_bytes`, big- or little-endian.
    fn pad(&mut self, len_bytes: usize, big_endian: bool, mut compress: impl FnMut(&[u8; N])) {
        let bits = self.total.wrapping_mul(8);
        self.block[self.filled] = 0x80;
        self.filled += 1;
        if self.filled > N - len_bytes {
            self.block[self.filled..].fill(0);
            compress(&self.block);
            self.filled = 0;
        }
        self.block[self.filled..N - len_bytes].fill(0);
        let len = &mut self.block[N - len_bytes..];
        if big_endian {
            len.copy_from_slice(&bits.to_be_bytes()[16 - len_bytes..]);
        } else {
            len.copy_from_slice(&bits.to_le_bytes()[..len_bytes]);
        }
        compress(&self.block);
    }
}

/// Each bit of `y` where `x`'s is set, of `z` where it is clear: MD5's
/// first two rounds and SHA-2's `Ch`.
fn choose<T>(x: T, y: T, z: T) -> T
where
    T: Copy + BitAnd<Output = T> + BitOr<Output = T> + Not<Output = T>,
{
    (x & y) | (!x & z)
}

/// Each bit as most of `x`, `y` and `z` have it: SHA-2's `Maj`.
fn majority<T>(x: T, y: T, z: T) -> T
where
    T: Copy + BitAnd<Output = T> + BitXor<Output = T>,
{
    (x & y) ^ (x & z) ^ (y & z)
}

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];
/// Which word each of MD5's steps reads.
const MD5_G: [usize; 64] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 1, 6, 11, 0, 5, 10, 15, 4, 9, 14, 3, 8,
    13, 2, 7, 12, 5, 8, 11, 14, 1, 4, 7, 10, 13, 0, 3, 6, 9, 12, 15, 2, 0, 7, 14, 5, 12, 3, 10, 1,
    8, 15, 6, 13, 4, 11, 2, 9,
];
/// How far each step rotates.
const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

#[derive(Clone)]
pub(crate) struct Md5 {
    state: [u32; 4],
    blocks: Blocks<64>,
}

impl Default for Md5 {
    fn default() -> Self {
        Md5 {
            state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476],
            blocks: Blocks::default(),
        }
    }
}

fn md5_compress(state: &mut [u32; 4], block: &[u8; 64]) {
    let mut x = [0u32; 16];
    for (i, word) in x.iter_mut().enumerate() {
        *word = u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().expect("four bytes"));
    }
    let [mut a, mut b, mut c, mut d] = *state;
    for i in 0..64 {
        let f = match i / 16 {
            0 => choose(b, c, d),
            1 => choose(d, b, c),
            2 => b ^ c ^ d,
            _ => c ^ (b | !d),
        };
        let sum = a
            .wrapping_add(f)
            .wrapping_add(MD5_K[i])
            .wrapping_add(x[MD5_G[i]]);
        (a, d, c) = (d, c, b);
        b = b.wrapping_add(sum.rotate_left(MD5_S[i]));
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d]) {
        *s = s.wrapping_add(v);
    }
}

impl Hash for Md5 {
    const LEN: usize = 16;

    fn update(&mut self, bytes: &[u8]) {
        let state = &mut self.state;
        self.blocks.feed(bytes, |block| md5_compress(state, block));
    }

    fn finish(mut self) -> [u8; 32] {
        let state = &mut self.state;
        self.blocks
            .pad(8, false, |block| md5_compress(state, block));
        let mut out = [0; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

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

#[derive(Clone)]
pub(crate) struct Sha256 {
    state: [u32; 8],
    blocks: Blocks<64>,
}

impl Default for Sha256 {
    fn default() -> Self {
        Sha256 {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            blocks: Blocks::default(),
        }
    }
}

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().expect("four bytes"));
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let mut v = *state;
    for i in 0..64 {
        let [a, b, c, d, e, f, g, h] = v;
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(choose(e, f, g))
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let t2 = s0.wrapping_add(majority(a, b, c));
        v = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
    }
    for (s, x) in state.iter_mut().zip(v) {
        *s = s.wrapping_add(x);
    }
}

impl Hash for Sha256 {
    const LEN: usize = 32;

    fn update(&mut self, bytes: &[u8]) {
        let state = &mut self.state;
        self.blocks
            .feed(bytes, |block| sha256_compress(state, block));
    }

    fn finish(mut self) -> [u8; 32] {
        let state = &mut self.state;
        self.blocks
            .pad(8, true, |block| sha256_compress(state, block));
        let mut out = [0; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Bytes that are a secret, or are made from one, zeroed as they are
/// dropped: a password, a key, a key derived from either, a digest that
/// stands for the password (Digest's HA1). Built in place, a growable
/// buffer at its whole length first, so that no copy is left behind as it
/// grows; its bytes are lent, never moved out, and it is neither copied
/// nor printed. The options' passwords and tokens are given in one
/// ([`Secret::joined`]), made from the application's bytes.
pub struct Secret<B: AsMut<[u8]>>(B);

impl<B: AsMut<[u8]>> Secret<B> {
    /// Hold `bytes`, already at their whole length: an array, or a buffer
    /// that will not grow.
    pub(crate) fn new(bytes: B) -> Secret<B> {
        Secret(bytes)
    }

    /// The bytes, lent to be written in place.
    pub(crate) fn bytes_mut(&mut self) -> &mut [u8] {
        self.0.as_mut()
    }
}

impl<B: AsMut<[u8]> + AsRef<[u8]>> Secret<B> {
    /// The bytes, lent.
    pub fn bytes(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<const N: usize> Secret<[u8; N]> {
    /// The bytes, lent as the array they are.
    pub(crate) fn array(&self) -> &[u8; N] {
        &self.0
    }
}

impl Secret<Vec<u8>> {
    /// `parts` one after the other, room for all of them taken first.
    pub fn joined(parts: &[&[u8]]) -> Result<Secret<Vec<u8>>, OutOfMemory> {
        let mut out = Secret(Vec::new());
        out.0
            .try_reserve_exact(parts.iter().map(|p| p.len()).sum())
            .map_err(|_| OutOfMemory)?;
        for part in parts {
            out.extend(part);
        }
        Ok(out)
    }

    /// None: no bytes, and no room taken.
    pub(crate) fn empty() -> Secret<Vec<u8>> {
        Secret(Vec::new())
    }

    /// Room for `len` bytes, taken now, and none written yet.
    pub(crate) fn with_capacity(len: usize) -> Result<Secret<Vec<u8>>, OutOfMemory> {
        let mut out = Secret(Vec::new());
        out.0.try_reserve_exact(len).map_err(|_| OutOfMemory)?;
        Ok(out)
    }

    /// Room for `capacity` bytes in all: the bytes held are copied into a
    /// new buffer and the old one is zeroed as it is let go of, where a
    /// `Vec` grown in place would leave its old bytes behind.
    pub(crate) fn grow_to(&mut self, capacity: usize) -> Result<(), OutOfMemory> {
        if capacity > self.0.capacity() {
            let mut bigger = Secret::with_capacity(capacity)?;
            bigger.extend(&self.0);
            *self = bigger;
        }
        Ok(())
    }

    /// The room taken.
    pub(crate) fn capacity(&self) -> usize {
        self.0.capacity()
    }

    /// Add `bytes` in the room taken: they must fit, as a buffer that grew
    /// would leave a copy of what it held behind.
    pub(crate) fn extend(&mut self, bytes: &[u8]) {
        assert!(
            bytes.len() <= self.0.capacity() - self.0.len(),
            "a secret grows only in the room taken for it"
        );
        self.0
            .try_extend_from_slice(bytes)
            .expect("it fits the room taken");
    }

    /// Its bytes zeroed and let go of, the room taken kept.
    pub(crate) fn clear(&mut self) {
        self.0.fill(0);
        self.0.clear();
    }

    /// Its length, without lending the bytes.
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// A copy of the secret, made at its whole length.
    pub fn try_clone(&self) -> Result<Secret<Vec<u8>>, OutOfMemory> {
        Secret::joined(&[&self.0])
    }
}

impl<B: AsMut<[u8]>> Drop for Secret<B> {
    fn drop(&mut self) {
        let bytes = self.0.as_mut();
        bytes.fill(0);
        std::hint::black_box(bytes);
    }
}

/// What can be overwritten with zeroes where it is.
pub trait Zero {
    fn zero(&mut self);
}

impl<T: Copy + Default> Zero for Vec<T> {
    fn zero(&mut self) {
        self.fill(T::default());
        // Kept from being optimised away as a write never read.
        std::hint::black_box(self);
    }
}

impl<Z: Zero> Zero for &mut Z {
    fn zero(&mut self) {
        (**self).zero();
    }
}

/// A secret in the form a system's library takes it, bytes ended by a
/// zero or UTF-16 units, zeroed as it is dropped where [`Secret`] holds
/// bytes alone. Made at its whole length: its units are lent, in place,
/// and it does not grow.
pub struct Zeroed<Z: Zero>(Z);

impl<Z: Zero> Zeroed<Z> {
    pub fn new(units: Z) -> Zeroed<Z> {
        Zeroed(units)
    }
}

impl<T: Copy + Default> std::ops::Deref for Zeroed<Vec<T>> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T: Copy + Default> std::ops::DerefMut for Zeroed<Vec<T>> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

impl<Z: Zero> Drop for Zeroed<Z> {
    fn drop(&mut self) {
        self.0.zero();
    }
}

/// Compared as secrets are, every byte whatever the first difference
/// (`Curl_timestrcmp`): what a URL holds is compared whole.
impl PartialEq for Secret<Vec<u8>> {
    fn eq(&self, other: &Self) -> bool {
        crate::auth::creds::same_secret(&self.0, &other.0)
    }
}

impl Eq for Secret<Vec<u8>> {}

/// Its length alone: the bytes are a secret.
impl<B: AsMut<[u8]> + AsRef<[u8]>> std::fmt::Debug for Secret<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secret({} bytes)", self.0.as_ref().len())
    }
}

/// HMAC (RFC 2104) over SHA-256 of `parts`, one after the other, under
/// `key` (`Curl_hmacit` with `Curl_HMAC_SHA256`): a key longer than a
/// block is hashed first. What it makes is a key as often as not, and is
/// zeroed as it is dropped.
pub(crate) fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Secret<[u8; 32]> {
    hmac::<Sha256>(key, parts)
}

/// HMAC over MD5, likewise (`Curl_HMAC_MD5`), its 16 bytes.
pub(crate) fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> Secret<[u8; 16]> {
    let mut out = Secret([0; 16]);
    out.0.copy_from_slice(&hmac::<Md5>(key, parts).0[..16]);
    out
}

/// HMAC over `H`, whose blocks are 64 bytes, as MD5's and SHA-256's are:
/// the key's block, its two pads and the inner digest zeroed as they go.
fn hmac<H: Hash>(key: &[u8], parts: &[&[u8]]) -> Secret<[u8; 32]> {
    const BLOCK: usize = 64;
    let mut padded = Secret([0u8; BLOCK]);
    if key.len() > BLOCK {
        let mut hashed = H::default();
        hashed.update(key);
        let hashed = Secret(hashed.finish());
        padded.0[..H::LEN].copy_from_slice(&hashed.0[..H::LEN]);
    } else {
        padded.0[..key.len()].copy_from_slice(key);
    }
    let mut inner = H::default();
    inner.update(&Secret(padded.0.map(|b| b ^ 0x36)).0);
    for part in parts {
        inner.update(part);
    }
    let inner = Secret(inner.finish());
    let mut outer = H::default();
    outer.update(&Secret(padded.0.map(|b| b ^ 0x5c)).0);
    outer.update(&inner.0[..H::LEN]);
    Secret(outer.finish())
}

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// SHA-512 with its own initial values, cut to 256 bits (FIPS 180-4,
/// 5.3.6.2).
#[derive(Clone)]
pub(crate) struct Sha512_256 {
    state: [u64; 8],
    blocks: Blocks<128>,
}

impl Default for Sha512_256 {
    fn default() -> Self {
        Sha512_256 {
            state: [
                0x22312194fc2bf72c,
                0x9f555fa3c84c64c2,
                0x2393b86b6f53b151,
                0x963877195940eabd,
                0x96283ee2a88effe3,
                0xbe5e1e2553863992,
                0x2b0199fc2c85b8aa,
                0x0eb72ddc81c52ca2,
            ],
            blocks: Blocks::default(),
        }
    }
}

fn sha512_compress(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 80];
    for i in 0..16 {
        w[i] = u64::from_be_bytes(block[i * 8..i * 8 + 8].try_into().expect("eight bytes"));
    }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let mut v = *state;
    for i in 0..80 {
        let [a, b, c, d, e, f, g, h] = v;
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(choose(e, f, g))
            .wrapping_add(SHA512_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let t2 = s0.wrapping_add(majority(a, b, c));
        v = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
    }
    for (s, x) in state.iter_mut().zip(v) {
        *s = s.wrapping_add(x);
    }
}

impl Hash for Sha512_256 {
    const LEN: usize = 32;

    fn update(&mut self, bytes: &[u8]) {
        let state = &mut self.state;
        self.blocks
            .feed(bytes, |block| sha512_compress(state, block));
    }

    fn finish(mut self) -> [u8; 32] {
        let state = &mut self.state;
        self.blocks
            .pad(16, true, |block| sha512_compress(state, block));
        let mut out = [0; 32];
        for (i, word) in self.state[..4].iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex<H: Hash>(input: &[u8]) -> String {
        let mut h = H::default();
        h.update(input);
        h.finish()[..H::LEN]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// Fed in pieces, as at once.
    fn pieces<H: Hash>(input: &[u8]) -> String {
        let mut h = H::default();
        for chunk in input.chunks(7) {
            h.update(chunk);
        }
        h.finish()[..H::LEN]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// A key of a block's length is used as it is, as a shorter one is
    /// padded with zeros to it: only a longer one is hashed first.
    #[test]
    fn a_key_of_a_block_is_not_hashed() {
        let short = [0x5a; 63];
        let block = [&short[..], &[0]].concat();
        assert_eq!(
            hmac_sha256(&short, &[b"message"]).bytes(),
            hmac_sha256(&block, &[b"message"]).bytes()
        );
    }

    /// A secret's bytes are zeroed as it is dropped, whatever holds them.
    #[test]
    fn a_secret_is_zeroed_as_it_is_dropped() {
        let mut held = [7u8; 32];
        drop(Secret::new(&mut held[..]));
        assert_eq!(held, [0; 32]);
        let mut grown = vec![7u8; 5];
        drop(Secret::new(&mut grown));
        assert_eq!(grown, [0; 5]);
    }

    /// A secret's units for a system library are zeroed as they are
    /// dropped, bytes or UTF-16.
    #[test]
    fn a_library_s_secret_is_zeroed_as_it_is_dropped() {
        let mut bytes = b"pass\0".to_vec();
        drop(Zeroed::new(&mut bytes));
        assert_eq!(bytes, [0; 5]);
        let mut wide: Vec<u16> = "p\u{e9}ss\0".encode_utf16().collect();
        drop(Zeroed::new(&mut wide));
        assert_eq!(wide, [0; 5]);
        let mut lent = Zeroed::new(vec![1u16, 2]);
        lent[0] = 3;
        assert_eq!(lent[..], [3, 2]);
    }

    /// A secret made of parts, or grown in its room, stays where it was
    /// first put: no copy of it is left behind in memory let go of.
    #[test]
    fn a_secret_grows_only_in_its_room() {
        let mut s = Secret::with_capacity(8).unwrap();
        let at = s.bytes().as_ptr();
        s.extend(b"pass");
        s.extend(b"word");
        assert_eq!(s.bytes(), b"password");
        assert_eq!(s.bytes().as_ptr(), at, "not moved as it grew");
        let joined = Secret::joined(&[b"pass", b"", b"word"]).unwrap();
        assert_eq!(joined.bytes(), b"password");
        assert_eq!(joined.0.capacity(), 8, "the room of its parts alone");
        let copy = joined.try_clone().unwrap();
        assert_eq!((copy.bytes(), copy.0.capacity()), (&b"password"[..], 8));
        assert_eq!(format!("{copy:?}"), "Secret(8 bytes)");
    }

    /// Room a secret was not given is refused, not taken.
    #[test]
    #[should_panic = "a secret grows only in the room taken for it"]
    fn a_secret_takes_no_room_it_was_not_given() {
        let mut s = Secret::with_capacity(4).unwrap();
        s.extend(b"pass");
        s.extend(b"!");
    }

    /// The test cases of RFC 4231, the fifth's output truncated as it
    /// is there; the message also fed in two parts.
    #[test]
    fn hmacs_as_rfc_4231() {
        let hex = |d: &[u8]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let key4: Vec<u8> = (1..=25).collect();
        let long = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
        let cases: [(&[u8], &[u8], &str); 7] = [
            (
                &[0x0b; 20],
                b"Hi There",
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                b"Jefe",
                b"what do ya want for nothing?",
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
            (
                &[0xaa; 20],
                &[0xdd; 50],
                "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            ),
            (
                &key4,
                &[0xcd; 50],
                "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            ),
            (
                &[0x0c; 20],
                b"Test With Truncation",
                "a3b6167473100ee06e0c796c2955552b",
            ),
            (
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First",
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            ),
            (
                &[0xaa; 131],
                long,
                "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
            ),
        ];
        for (key, data, want) in cases {
            let mac = hex(hmac_sha256(key, &[data]).bytes());
            assert!(mac.starts_with(want), "{mac} for {want}");
            let (a, b) = data.split_at(data.len() / 3);
            assert_eq!(hex(hmac_sha256(key, &[a, b]).bytes()), mac);
        }
    }

    fn hex_of(d: &[u8]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// unit1601: MD5's digests, the empty input's among them.
    #[test]
    fn unit1601_md5() {
        assert_eq!(hex::<Md5>(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex::<Md5>(b"1"), "c4ca4238a0b923820dcc509a6f75849b");
        assert_eq!(
            hex::<Md5>(b"hello-you-fool"),
            "88670b6d5d742fada5cdf9b682875f22"
        );
    }

    /// unit1601: SHA-256's digests, the empty input's among them.
    #[test]
    fn unit1601_sha256() {
        assert_eq!(
            hex::<Sha256>(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex::<Sha256>(b"1"),
            "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b"
        );
        assert_eq!(
            hex::<Sha256>(b"hello-you-fool"),
            "cbb16a8ab9cbb935a8cba02e28c02630d1199c1f0217f47c9620f3efe82715ae"
        );
    }

    /// unit1601: HMAC-MD5's, with an empty key and data, and keyed with a
    /// password.
    #[test]
    fn unit1601_hmac_md5() {
        let mac = |key: &[u8], data: &[u8]| hex_of(hmac_md5(key, &[data]).bytes());
        assert_eq!(mac(b"", b""), "74e6f7298a9c2d168935f58c001bad88");
        assert_eq!(mac(b"Pa55worD", b""), "e5f5f564fabf58a72a93023b3a177d52");
        assert_eq!(mac(b"Pa55worD", b"1"), "d129754358dcab78dfcd7f2b29311337");
        assert_eq!(
            mac(b"Pa55worD", b"hello-you-fool"),
            "75f1a7b9f540e5a498839f645a276dd0"
        );
    }

    /// unit1601: HMAC-SHA256's, the same keys and data.
    #[test]
    fn unit1601_hmac_sha256() {
        let mac = |key: &[u8], data: &[u8]| hex_of(hmac_sha256(key, &[data]).bytes());
        assert_eq!(
            mac(b"", b""),
            "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad"
        );
        assert_eq!(
            mac(b"Pa55worD", b""),
            "ef4c89330233577fe6a27d617e39201c6bd41165ad26aa97f169cdaae1ef0dd9"
        );
        assert_eq!(
            mac(b"Pa55worD", b"1"),
            "8c9d740f32f7bbb7ece0077ec18e1fdb17026eaf9ccf763d2688566dc807bf59"
        );
        assert_eq!(
            mac(b"Pa55worD", b"hello-you-fool"),
            "e4816353abc68c34d4a8e5c8f31d12bdafd6587311e9e6f9932e0aba6949638c"
        );
    }

    /// unit1601: SHA-512/256's digests, of one block and of several.
    #[test]
    fn unit1601_sha512_256() {
        let twice = b"abcdefghijklmnopqrstuvwxyzzyxwvutsrqponMLKJIHGFEDCBA".repeat(2);
        let long = [
            &b"/long".repeat(66)[..],
            b"/long/long/long/long/path?with%20some=parameters",
        ]
        .concat();
        let seq: Vec<u8> = (1..=255).rev().collect();
        let cases: [(&[u8], &str); 8] = [
            (
                b"1",
                "18d27566bd1ac66b2332d8c54ad43f7bb22079c906d05f491f3f07a28d5c6990",
            ),
            (
                b"hello-you-fool",
                "af6fb4b0139bee13d1953cb8c7cd5b19f9cdcd21efdfa7425c0713eacc1a3976",
            ),
            (
                b"abc",
                "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23",
            ),
            (
                b"",
                "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a",
            ),
            (
                &twice,
                "ade95d553b9e4569db53a40492e78794ffc9985f93038645e19717727cbc3115",
            ),
            (
                &long,
                "bcabc62c0a22d5cbacace925cfceaaaf0ea1ed42468ae201ee2fdb39754773f1",
            ),
            (
                b"Simple string.",
                "decb3c81654ba0f5f0456b7e61f50df538a4fcb18a95ff59bc0482cf23b23256",
            ),
            (
                &seq,
                "2231f2a1b489b244f766a0b831edb7738a34dc11c82cf2b58860396b5c067037",
            ),
        ];
        for (input, want) in cases {
            assert_eq!(hex::<Sha512_256>(input), want, "{}", input.len());
        }
    }

    /// RFC 1321's and FIPS 180's vectors.
    #[test]
    fn hashes_as_the_standards() {
        assert_eq!(hex::<Md5>(b""), "d41d8cd98f00b204e9800998ecf8427e");
        let alnum =
            b"12345678901234567890123456789012345678901234567890123456789012345678901234567890";
        assert_eq!(hex::<Md5>(alnum), "57edf4a22be3c955ac49da2e2107b67a");
        assert_eq!(
            hex::<Sha256>(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    /// The longest input whose length fits in its last block, and one
    /// longer: `a` repeated, as `md5sum`, `sha256sum` and `openssl dgst
    /// -sha512-256` hash it.
    #[test]
    fn pads_the_last_block_as_c() {
        let a55 = [b'a'; 55];
        assert_eq!(hex::<Md5>(&a55), "ef1772b6dff9a122358552954ad0df65");
        assert_eq!(
            hex::<Sha256>(&a55),
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"
        );
        assert_eq!(
            hex::<Sha512_256>(&a55),
            "f6513468f05e7cec7d52fc337ef79dfa7c82520268d3aeba4002ead9a5642916"
        );
        let a111 = [b'a'; 111];
        assert_eq!(hex::<Md5>(&a111), "089f243d1e831c5879aa375ee364a06e");
        assert_eq!(
            hex::<Sha256>(&a111),
            "6374f73208854473827f6f6a3f43b1f53eaa3b82c21c1a6d69a2110b2a79baad"
        );
        assert_eq!(
            hex::<Sha512_256>(&a111),
            "0239e429f98d0ed61ee8e2a7c30afe98c1c3a80ce5dff62a107e9c538f7632ce"
        );
    }

    /// Lengths around a block's padding boundary, fed in pieces.
    #[test]
    fn pads_at_every_length() {
        for len in 0..300 {
            let input: Vec<u8> = (0..len).map(|i| i as u8).collect();
            assert_eq!(hex::<Md5>(&input), pieces::<Md5>(&input));
            assert_eq!(hex::<Sha256>(&input), pieces::<Sha256>(&input));
            assert_eq!(hex::<Sha512_256>(&input), pieces::<Sha512_256>(&input));
        }
    }
}
