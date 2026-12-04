///|
/// Pure MoonBit RFC 7914 scrypt KDF + libsodium pickparams mapping.
#derive(Eq, Debug)
pub suberror ScryptError {
  InvalidCostN(Int32)
  InvalidBlockSizeR(Int32)
  InvalidParallelismP(Int32)
  InvalidOutputLength(Int32)
  ParamsTooLarge
}

///|
fn rotl32(x : UInt32, n : Int32) -> UInt32 {
  (x << n) | (x >> (32 - n))
}

///|
fn load_le32(buf : FixedArray[Byte], off : Int32) -> UInt32 {
  buf[off].to_uint() |
  (buf[off + 1].to_uint() << 8) |
  (buf[off + 2].to_uint() << 16) |
  (buf[off + 3].to_uint() << 24)
}

///|
fn store_le32(buf : FixedArray[Byte], off : Int32, v : UInt32) -> Unit {
  buf[off] = (v & 0xFFU).to_byte()
  buf[off + 1] = ((v >> 8) & 0xFFU).to_byte()
  buf[off + 2] = ((v >> 16) & 0xFFU).to_byte()
  buf[off + 3] = ((v >> 24) & 0xFFU).to_byte()
}

///|
fn salsa20_8_core(b : FixedArray[UInt32]) -> Unit {
  let x = FixedArray::make(16, 0U)
  for i in 0..<16 {
    x[i] = b[i]
  }
  for _ in 0..<4 {
    // Column round
    x[4] = x[4] ^ rotl32(x[0] + x[12], 7)
    x[8] = x[8] ^ rotl32(x[4] + x[0], 9)
    x[12] = x[12] ^ rotl32(x[8] + x[4], 13)
    x[0] = x[0] ^ rotl32(x[12] + x[8], 18)
    x[9] = x[9] ^ rotl32(x[5] + x[1], 7)
    x[13] = x[13] ^ rotl32(x[9] + x[5], 9)
    x[1] = x[1] ^ rotl32(x[13] + x[9], 13)
    x[5] = x[5] ^ rotl32(x[1] + x[13], 18)
    x[14] = x[14] ^ rotl32(x[10] + x[6], 7)
    x[2] = x[2] ^ rotl32(x[14] + x[10], 9)
    x[6] = x[6] ^ rotl32(x[2] + x[14], 13)
    x[10] = x[10] ^ rotl32(x[6] + x[2], 18)
    x[3] = x[3] ^ rotl32(x[15] + x[11], 7)
    x[7] = x[7] ^ rotl32(x[3] + x[15], 9)
    x[11] = x[11] ^ rotl32(x[7] + x[3], 13)
    x[15] = x[15] ^ rotl32(x[11] + x[7], 18)
    // Row round
    x[1] = x[1] ^ rotl32(x[0] + x[3], 7)
    x[2] = x[2] ^ rotl32(x[1] + x[0], 9)
    x[3] = x[3] ^ rotl32(x[2] + x[1], 13)
    x[0] = x[0] ^ rotl32(x[3] + x[2], 18)
    x[6] = x[6] ^ rotl32(x[5] + x[4], 7)
    x[7] = x[7] ^ rotl32(x[6] + x[5], 9)
    x[4] = x[4] ^ rotl32(x[7] + x[6], 13)
    x[5] = x[5] ^ rotl32(x[4] + x[7], 18)
    x[11] = x[11] ^ rotl32(x[10] + x[9], 7)
    x[8] = x[8] ^ rotl32(x[11] + x[10], 9)
    x[9] = x[9] ^ rotl32(x[8] + x[11], 13)
    x[10] = x[10] ^ rotl32(x[9] + x[8], 18)
    x[12] = x[12] ^ rotl32(x[15] + x[14], 7)
    x[13] = x[13] ^ rotl32(x[12] + x[15], 9)
    x[14] = x[14] ^ rotl32(x[13] + x[12], 13)
    x[15] = x[15] ^ rotl32(x[14] + x[13], 18)
  }
  for i in 0..<16 {
    b[i] = b[i] + x[i]
  }
}

///|
/// RFC 7914 Section 4: scryptBlockMix operating on 32-bit words (length = 32 * r).
fn block_mix(
  src : FixedArray[UInt32],
  src_off : Int32,
  dst : FixedArray[UInt32],
  dst_off : Int32,
  r : Int32,
  x : FixedArray[UInt32],
) -> Unit {
  let last_block_off = src_off + (2 * r - 1) * 16
  for k in 0..<16 {
    x[k] = src[last_block_off + k]
  }
  for i in 0..<(2 * r) {
    let bi_off = src_off + i * 16
    for k in 0..<16 {
      x[k] = x[k] ^ src[bi_off + k]
    }
    salsa20_8_core(x)
    let out_block = if i % 2 == 0 { i / 2 } else { r + i / 2 }
    let out_off = dst_off + out_block * 16
    for k in 0..<16 {
      dst[out_off + k] = x[k]
    }
  }
}

///|
/// RFC 7914 Section 5: scryptROMix operating on 32-bit words.
fn ro_mix(
  b : FixedArray[UInt32],
  b_off : Int32,
  r : Int32,
  n : Int32,
  v : FixedArray[UInt32],
  xy : FixedArray[UInt32],
  tmp : FixedArray[UInt32],
) -> Unit {
  let words = 32 * r
  let mask = (n - 1).reinterpret_as_uint()
  // X = B
  for k in 0..<words {
    xy[k] = b[b_off + k]
  }
  // Fill V[0..n-1]
  for i in 0..<n {
    let v_off = i * words
    for k in 0..<words {
      v[v_off + k] = xy[k]
    }
    block_mix(xy, 0, xy, words, r, tmp)
    // copy Y back to X
    for k in 0..<words {
      xy[k] = xy[words + k]
    }
  }
  // Second pass
  for _ in 0..<n {
    // Integerify(X) mod N = low 32-bit word of X[2r - 1] & (N - 1)
    let j = (xy[(2 * r - 1) * 16] & mask).reinterpret_as_int()
    let vj_off = j * words
    for k in 0..<words {
      xy[k] = xy[k] ^ v[vj_off + k]
    }
    block_mix(xy, 0, xy, words, r, tmp)
    for k in 0..<words {
      xy[k] = xy[words + k]
    }
  }
  for k in 0..<words {
    b[b_off + k] = xy[k]
  }
}

///|
/// Derive a key using RFC 7914 scrypt(password, salt, n, r, p, dk_len).
/// n must be a power of 2 >= 2.
pub fn scrypt(
  password : Bytes,
  salt : Bytes,
  n : Int32,
  r : Int32,
  p : Int32,
  dk_len : Int32,
) -> Bytes raise ScryptError {
  if n < 2 || (n & (n - 1)) != 0 {
    raise InvalidCostN(n)
  }
  if r < 1 {
    raise InvalidBlockSizeR(r)
  }
  if p < 1 {
    raise InvalidParallelismP(p)
  }
  if dk_len < 1 {
    raise InvalidOutputLength(dk_len)
  }
  // Guard against excessive allocations (> 256M words = 1 GiB)
  let block_words = 32 * r
  if n > 268435456 / block_words {
    raise ParamsTooLarge
  }
  let block_bytes = 128 * r
  let b_bytes = pbkdf2_hmac_sha256_c1(password, salt, p * block_bytes).to_fixedarray()
  let total_words = p * block_words
  let b_words = FixedArray::make(total_words, 0U)
  for i in 0..<total_words {
    b_words[i] = load_le32(b_bytes, i * 4)
  }
  let v = FixedArray::make(n * block_words, 0U)
  let xy = FixedArray::make(2 * block_words, 0U)
  let tmp = FixedArray::make(16, 0U)
  for i in 0..<p {
    ro_mix(b_words, i * block_words, r, n, v, xy, tmp)
  }
  for i in 0..<total_words {
    store_le32(b_bytes, i * 4, b_words[i])
  }
  pbkdf2_hmac_sha256_c1(password, Bytes::from_array(b_bytes), dk_len)
}

///|
// Ported from jedisct1/libsodium (src/libsodium/crypto_pwhash/scryptsalsa208sha256/pwhash_scryptsalsa208sha256.c):
// https://github.com/jedisct1/libsodium
//
// ISC License
//
// Copyright (c) 2013-2026
// Frank Denis <j at pureftpd dot org>
//
// Permission to use, copy, modify, and/or distribute this software for any
// purpose with or without fee is hereby granted, provided that the above
// copyright notice and this permission notice appear in all copies.
//
// THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
// WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
// ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
// WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
// ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
// OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

///|
/// Map libsodium (opslimit, memlimit) to scrypt (n_log2, r, p) using libsodium's
/// exact `pickparams` algorithm from crypto_pwhash_scryptsalsa208sha256.
pub fn libsodium_pickparams(
  opslimit_in : UInt64,
  memlimit : UInt64,
) -> (Int32, Int32, Int32) raise ScryptError {
  let opslimit = if opslimit_in < 32768UL { 32768UL } else { opslimit_in }
  let r = 8
  let r64 = 8UL
  if opslimit < memlimit / 32UL {
    let p = 1
    let max_n = opslimit / (r64 * 4UL)
    let mut n_log2 = 1
    while n_log2 < 63 {
      if 1UL << n_log2 > max_n / 2UL {
        break
      }
      n_log2 += 1
    }
    (n_log2, r, p)
  } else {
    let max_n = memlimit / (r64 * 128UL)
    let mut n_log2 = 1
    while n_log2 < 63 {
      if 1UL << n_log2 > max_n / 2UL {
        break
      }
      n_log2 += 1
    }
    let mut max_rp = opslimit / 4UL / (1UL << n_log2)
    if max_rp > 0x3fffffffUL {
      max_rp = 0x3fffffffUL
    }
    let p = (max_rp / r64).to_int()
    if p < 1 {
      raise InvalidParallelismP(p)
    }
    (n_log2, r, p)
  }
}

///|
/// Derive a key using libsodium's scryptsalsa208sha256 parameter convention.
pub fn scrypt_libsodium(
  password : Bytes,
  salt : Bytes,
  opslimit : UInt64,
  memlimit : UInt64,
  dk_len : Int32,
) -> Bytes raise ScryptError {
  let (n_log2, r, p) = libsodium_pickparams(opslimit, memlimit)
  if n_log2 < 1 || n_log2 > 22 {
    raise ParamsTooLarge
  }
  let n = 1 << n_log2
  scrypt(password, salt, n, r, p, dk_len)
}
