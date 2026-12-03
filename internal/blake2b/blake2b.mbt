///|
/// RFC 7693 BLAKE2b cryptographic hash implementation in pure MoonBit.
#derive(Eq, Debug)
pub suberror Blake2bError {
  InvalidDigestLength(Int32)
  InvalidKeyLength(Int32)
}

///|
let iv : FixedArray[UInt64] = [
  0x6a09e667f3bcc908UL, 0xbb67ae8584caa73bUL, 0x3c6ef372fe94f82bUL, 0xa54ff53a5f1d36f1UL,
  0x510e527fade682d1UL, 0x9b05688c2b3e6c1fUL, 0x1f83d9abfb41bd6bUL, 0x5be0cd19137e2179UL,
]

///|
let sigma : FixedArray[FixedArray[Int32]] = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
]

///|
fn rotr64(x : UInt64, n : Int32) -> UInt64 {
  (x >> n) | (x << (64 - n))
}

///|
fn load_le64(buf : FixedArray[Byte], offset : Int32) -> UInt64 {
  buf[offset].to_uint64() |
  (buf[offset + 1].to_uint64() << 8) |
  (buf[offset + 2].to_uint64() << 16) |
  (buf[offset + 3].to_uint64() << 24) |
  (buf[offset + 4].to_uint64() << 32) |
  (buf[offset + 5].to_uint64() << 40) |
  (buf[offset + 6].to_uint64() << 48) |
  (buf[offset + 7].to_uint64() << 56)
}

///|
fn g(
  v : FixedArray[UInt64],
  a : Int32,
  b : Int32,
  c : Int32,
  d : Int32,
  x : UInt64,
  y : UInt64,
) -> Unit {
  v[a] = v[a] + v[b] + x
  v[d] = rotr64(v[d] ^ v[a], 32)
  v[c] = v[c] + v[d]
  v[b] = rotr64(v[b] ^ v[c], 24)
  v[a] = v[a] + v[b] + y
  v[d] = rotr64(v[d] ^ v[a], 16)
  v[c] = v[c] + v[d]
  v[b] = rotr64(v[b] ^ v[c], 63)
}

///|
pub struct Hasher {
  h : FixedArray[UInt64]
  buf : FixedArray[Byte]
  mut buf_len : Int32
  mut t0 : UInt64
  mut t1 : UInt64
  out_len : Int32
}

///|
pub fn Hasher::new(
  out_len~ : Int32 = 64,
  key~ : Bytes = b"",
) -> Hasher raise Blake2bError {
  if out_len < 1 || out_len > 64 {
    raise InvalidDigestLength(out_len)
  }
  let key_len = key.length()
  if key_len > 64 {
    raise InvalidKeyLength(key_len)
  }
  let h = FixedArray::make(8, 0UL)
  for i in 0..<8 {
    h[i] = iv[i]
  }
  let param = 0x01010000UL | (key_len.to_uint64() << 8) | out_len.to_uint64()
  h[0] = h[0] ^ param
  let hasher : Hasher = {
    h,
    buf: FixedArray::make(128, b'\x00'),
    buf_len: 0,
    t0: 0UL,
    t1: 0UL,
    out_len,
  }
  if key_len > 0 {
    let block = FixedArray::make(128, b'\x00')
    for i in 0..<key_len {
      block[i] = key[i]
    }
    hasher.update(Bytes::from_array(block))
  }
  hasher
}

///|
fn Hasher::add_counter(self : Hasher, inc : UInt64) -> Unit {
  let prev = self.t0
  self.t0 = self.t0 + inc
  if self.t0 < prev {
    self.t1 = self.t1 + 1UL
  }
}

///|
fn Hasher::compress(self : Hasher, last : Bool) -> Unit {
  let m = FixedArray::make(16, 0UL)
  for i in 0..<16 {
    m[i] = load_le64(self.buf, i * 8)
  }
  let v = FixedArray::make(16, 0UL)
  for i in 0..<8 {
    v[i] = self.h[i]
    v[i + 8] = iv[i]
  }
  v[12] = v[12] ^ self.t0
  v[13] = v[13] ^ self.t1
  if last {
    v[14] = v[14] ^ 0xFFFFFFFFFFFFFFFFUL
  }
  for r in 0..<12 {
    let s = sigma[r]
    g(v, 0, 4, 8, 12, m[s[0]], m[s[1]])
    g(v, 1, 5, 9, 13, m[s[2]], m[s[3]])
    g(v, 2, 6, 10, 14, m[s[4]], m[s[5]])
    g(v, 3, 7, 11, 15, m[s[6]], m[s[7]])
    g(v, 0, 5, 10, 15, m[s[8]], m[s[9]])
    g(v, 1, 6, 11, 12, m[s[10]], m[s[11]])
    g(v, 2, 7, 8, 13, m[s[12]], m[s[13]])
    g(v, 3, 4, 9, 14, m[s[14]], m[s[15]])
  }
  for i in 0..<8 {
    self.h[i] = self.h[i] ^ v[i] ^ v[i + 8]
  }
}

///|
pub fn Hasher::update(self : Hasher, data : Bytes) -> Unit {
  let len = data.length()
  for i in 0..<len {
    if self.buf_len == 128 {
      self.add_counter(128UL)
      self.compress(false)
      self.buf_len = 0
    }
    self.buf[self.buf_len] = data[i]
    self.buf_len += 1
  }
}

///|
pub fn Hasher::finalize(self : Hasher) -> Bytes {
  self.add_counter(self.buf_len.to_uint64())
  for i in self.buf_len..<128 {
    self.buf[i] = b'\x00'
  }
  self.compress(true)
  let out = FixedArray::make(self.out_len, b'\x00')
  for i in 0..<self.out_len {
    let word = self.h[i / 8]
    out[i] = ((word >> (i % 8 * 8)) & 0xFFUL).to_byte()
  }
  Bytes::from_array(out)
}

///|
pub fn hash(
  data : Bytes,
  out_len~ : Int32 = 64,
  key~ : Bytes = b"",
) -> Bytes raise Blake2bError {
  let hasher = Hasher::new(out_len~, key~)
  hasher.update(data)
  hasher.finalize()
}

///|
pub fn hash_256(data : Bytes) -> Bytes {
  try! hash(data, out_len=32)
}

///|
pub fn hash_512(data : Bytes) -> Bytes {
  try! hash(data, out_len=64)
}
