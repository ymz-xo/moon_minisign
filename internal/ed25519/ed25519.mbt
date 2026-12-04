///|
// 16-limb GF(2^255-19) field arithmetic (car25519, sel25519, fe_pack, fe_unpack)
// and modulo-L scalar reduction / point decoding (mod_l, point_unpack_neg) are
// adapted from TweetNaCl (https://tweetnacl.cr.yp.to/, Public Domain) and
// extended with strict RFC 8032 canonical point and scalar checks.

///|
/// Pure MoonBit RFC 8032 Ed25519 digital signature implementation.
#derive(Eq, Debug)
pub suberror Ed25519Error {
  InvalidSeedLength(Int32)
  InvalidPublicKeyLength(Int32)
  InvalidSignatureLength(Int32)
}

///|
type Fe = FixedArray[Int64]

///|
fn fe_zero() -> Fe {
  FixedArray::make(16, 0L)
}

///|
fn fe_one() -> Fe {
  let r = FixedArray::make(16, 0L)
  r[0] = 1L
  r
}

///|
fn fe_copy(a : Fe) -> Fe {
  let r = FixedArray::make(16, 0L)
  for i in 0..<16 {
    r[i] = a[i]
  }
  r
}

///|
let gf_d : Fe = [
  0x78a3L, 0x1359L, 0x4dcaL, 0x75ebL, 0xd8abL, 0x4141L, 0x0a4dL, 0x0070L, 0xe898L,
  0x7779L, 0x4079L, 0x8cc7L, 0xfe73L, 0x2b6fL, 0x6ceeL, 0x5203L,
]

///|
let gf_d2 : Fe = [
  0xf159L, 0x26b2L, 0x9b94L, 0xebd6L, 0xb156L, 0x8283L, 0x149aL, 0x00e0L, 0xd130L,
  0xeef3L, 0x80f2L, 0x198eL, 0xfce7L, 0x56dfL, 0xd9dcL, 0x2406L,
]

///|
let gf_x : Fe = [
  0xd51aL, 0x8f25L, 0x2d60L, 0xc956L, 0xa7b2L, 0x9525L, 0xc760L, 0x692cL, 0xdc5cL,
  0xfdd6L, 0xe231L, 0xc0a4L, 0x53feL, 0xcd6eL, 0x36d3L, 0x2169L,
]

///|
let gf_y : Fe = [
  0x6658L, 0x6666L, 0x6666L, 0x6666L, 0x6666L, 0x6666L, 0x6666L, 0x6666L, 0x6666L,
  0x6666L, 0x6666L, 0x6666L, 0x6666L, 0x6666L, 0x6666L, 0x6666L,
]

///|
let gf_i : Fe = [
  0xa0b0L, 0x4a0eL, 0x1b27L, 0xc4eeL, 0xe478L, 0xad2fL, 0x1806L, 0x2f43L, 0xd7a7L,
  0x3dfbL, 0x0099L, 0x2b4dL, 0xdf0bL, 0x4fc1L, 0x2480L, 0x2b83L,
]

///|
/// Curve order L in little-endian bytes: 2^252 + 27742317777372353535851937790883648493
let order_l : FixedArray[Int64] = [
  0xedL, 0xd3L, 0xf5L, 0x5cL, 0x1aL, 0x63L, 0x12L, 0x58L, 0xd6L, 0x9cL, 0xf7L, 0xa2L,
  0xdeL, 0xf9L, 0xdeL, 0x14L, 0x00L, 0x00L, 0x00L, 0x00L, 0x00L, 0x00L, 0x00L, 0x00L,
  0x00L, 0x00L, 0x00L, 0x00L, 0x00L, 0x00L, 0x00L, 0x10L,
]

///|
fn car25519(o : Fe) -> Unit {
  for i in 0..<16 {
    o[i] = o[i] + 65536L
    let c = o[i] >> 16
    if i < 15 {
      o[i + 1] = o[i + 1] + c - 1L
    } else {
      o[0] = o[0] + 38L * (c - 1L)
    }
    o[i] = o[i] - (c << 16)
  }
}

///|
fn sel25519(p : Fe, q : Fe, b : Int32) -> Unit {
  let c = -b.to_int64()
  for i in 0..<16 {
    let t = c & (p[i] ^ q[i])
    p[i] = p[i] ^ t
    q[i] = q[i] ^ t
  }
}

///|
fn fe_add(a : Fe, b : Fe) -> Fe {
  let o = fe_zero()
  for i in 0..<16 {
    o[i] = a[i] + b[i]
  }
  o
}

///|
fn fe_sub(a : Fe, b : Fe) -> Fe {
  let o = fe_zero()
  for i in 0..<16 {
    o[i] = a[i] - b[i]
  }
  o
}

///|
fn fe_mul(a : Fe, b : Fe) -> Fe {
  let t = FixedArray::make(31, 0L)
  for i in 0..<16 {
    for j in 0..<16 {
      t[i + j] = t[i + j] + a[i] * b[j]
    }
  }
  for i in 0..<15 {
    t[i] = t[i] + 38L * t[i + 16]
  }
  let o = fe_zero()
  for i in 0..<16 {
    o[i] = t[i]
  }
  car25519(o)
  car25519(o)
  o
}

///|
fn fe_sq(a : Fe) -> Fe {
  fe_mul(a, a)
}

///|
fn fe_inv(i : Fe) -> Fe {
  let mut c = fe_copy(i)
  for a = 253; a >= 0; a = a - 1 {
    c = fe_sq(c)
    if a != 2 && a != 4 {
      c = fe_mul(c, i)
    }
  }
  c
}

///|
fn fe_pow2523(i : Fe) -> Fe {
  let mut c = fe_copy(i)
  for a = 250; a >= 0; a = a - 1 {
    c = fe_sq(c)
    if a != 1 {
      c = fe_mul(c, i)
    }
  }
  c
}

///|
fn fe_pack(n : Fe) -> Bytes {
  let t = fe_copy(n)
  car25519(t)
  car25519(t)
  car25519(t)
  let m = fe_zero()
  for _ in 0..<2 {
    m[0] = t[0] - 0xffedL
    for i in 1..<15 {
      m[i] = t[i] - 0xffffL - ((m[i - 1] >> 16) & 1L)
      m[i - 1] = m[i - 1] & 0xffffL
    }
    m[15] = t[15] - 0x7fffL - ((m[14] >> 16) & 1L)
    let b = ((m[15] >> 16) & 1L).to_int()
    m[14] = m[14] & 0xffffL
    sel25519(t, m, 1 - b)
  }
  let o = FixedArray::make(32, b'\x00')
  for i in 0..<16 {
    o[2 * i] = (t[i] & 0xffL).to_byte()
    o[2 * i + 1] = ((t[i] >> 8) & 0xffL).to_byte()
  }
  Bytes::from_array(o)
}

///|
fn fe_unpack(n : Bytes) -> Fe {
  let o = fe_zero()
  for i in 0..<16 {
    o[i] = n[2 * i].to_int64() + (n[2 * i + 1].to_int64() << 8)
  }
  o[15] = o[15] & 0x7fffL
  o
}

///|
fn fe_neq(a : Fe, b : Fe) -> Bool {
  let c = fe_pack(a)
  let d = fe_pack(b)
  let mut diff = 0
  for i in 0..<32 {
    diff = diff | (c[i].to_int() ^ d[i].to_int())
  }
  diff != 0
}

///|
fn fe_par(a : Fe) -> Int32 {
  let d = fe_pack(a)
  d[0].to_int() & 1
}

///|
/// Check whether 32-byte little-endian integer y (with top bit cleared) is strictly < p = 2^255 - 19.
fn is_canonical_y(b : Bytes) -> Bool {
  let mut all_ff = true
  for i in 1..<31 {
    if b[i] != b'\xff' {
      all_ff = false
    }
  }
  let top = b[31].to_int() & 0x7f
  if top == 0x7f && all_ff && b[0].to_int() >= 0xed {
    return false
  }
  true
}

///|
/// Check whether 32-byte little-endian scalar s is strictly < L.
fn is_canonical_scalar(s : Bytes) -> Bool {
  for i = 31; i >= 0; i = i - 1 {
    let si = s[i].to_int64()
    let li = order_l[i]
    if si < li {
      return true
    }
    if si > li {
      return false
    }
  }
  false
}

///|
priv struct Point {
  x : Fe
  y : Fe
  z : Fe
  t : Fe
}

///|
fn point_identity() -> Point {
  { x: fe_zero(), y: fe_one(), z: fe_one(), t: fe_zero(), }
}

///|
fn point_base() -> Point {
  { x: fe_copy(gf_x), y: fe_copy(gf_y), z: fe_one(), t: fe_mul(gf_x, gf_y), }
}

///|
fn point_add(p : Point, q : Point) -> Point {
  let a = fe_mul(fe_sub(p.y, p.x), fe_sub(q.y, q.x))
  let b = fe_mul(fe_add(p.y, p.x), fe_add(q.y, q.x))
  let c = fe_mul(fe_mul(p.t, q.t), gf_d2)
  let d = fe_mul(p.z, q.z)
  let d2 = fe_add(d, d)
  let e = fe_sub(b, a)
  let f = fe_sub(d2, c)
  let g = fe_add(d2, c)
  let h = fe_add(b, a)
  { x: fe_mul(e, f), y: fe_mul(h, g), z: fe_mul(g, f), t: fe_mul(e, h), }
}

///|
fn point_cswap(p : Point, q : Point, b : Int32) -> Unit {
  sel25519(p.x, q.x, b)
  sel25519(p.y, q.y, b)
  sel25519(p.z, q.z, b)
  sel25519(p.t, q.t, b)
}

///|
fn scalarmult(q_in : Point, s : Bytes) -> Point {
  let mut p = point_identity()
  let mut q = {
    x: fe_copy(q_in.x),
    y: fe_copy(q_in.y),
    z: fe_copy(q_in.z),
    t: fe_copy(q_in.t),
  }
  for i = 255; i >= 0; i = i - 1 {
    let b = (s[i / 8].to_int() >> (i & 7)) & 1
    point_cswap(p, q, b)
    q = point_add(q, p)
    p = point_add(p, p)
    point_cswap(p, q, b)
  }
  p
}

///|
fn scalarbase(s : Bytes) -> Point {
  scalarmult(point_base(), s)
}

///|
fn point_pack(q : Point) -> Bytes {
  let zi = fe_inv(q.z)
  let tx = fe_mul(q.x, zi)
  let ty = fe_mul(q.y, zi)
  let r = fe_pack(ty).to_fixedarray()
  let parity = fe_par(tx)
  r[31] = (r[31].to_int() ^ (parity << 7)).to_byte()
  Bytes::from_array(r)
}

///|
fn point_unpack_neg(p : Bytes) -> Point? {
  if !is_canonical_y(p) {
    return None
  }
  let y = fe_unpack(p)
  let z = fe_one()
  let num = fe_sub(fe_sq(y), z)
  let den = fe_add(fe_mul(fe_sq(y), gf_d), z)
  let den2 = fe_sq(den)
  let den4 = fe_sq(den2)
  let den6 = fe_mul(den4, den2)
  let mut x = fe_mul(fe_mul(num, den2), den) // num * den^3
  let chk_base = fe_mul(fe_mul(num, den6), den) // num * den^7
  x = fe_mul(x, fe_pow2523(chk_base))
  let mut chk = fe_mul(fe_sq(x), den)
  if fe_neq(chk, num) {
    x = fe_mul(x, gf_i)
    chk = fe_mul(fe_sq(x), den)
    if fe_neq(chk, num) {
      return None
    }
  }
  // RFC 8032 §5.1.3: if x == 0 and sign bit is 1, decoding MUST fail
  let sign_bit = p[31].to_int() >> 7
  if !fe_neq(x, fe_zero()) && sign_bit == 1 {
    return None
  }
  // Negate X so that we return -A (matching TweetNaCl convention for S*B + k*(-A))
  if fe_par(x) == sign_bit {
    x = fe_sub(fe_zero(), x)
  }
  let t = fe_mul(x, y)
  Some({ x, y, z, t, })
}

///|
/// Reduce a 64-byte little-endian integer modulo curve order L into 32 bytes.
fn mod_l(x : FixedArray[Int64]) -> Bytes {
  for i = 63; i >= 32; i = i - 1 {
    let mut carry = 0L
    let j_end = i - 12
    for j = i - 32; j < j_end; j = j + 1 {
      x[j] = x[j] + carry - 16L * x[i] * order_l[j - (i - 32)]
      carry = (x[j] + 128L) >> 8
      x[j] = x[j] - (carry << 8)
    }
    x[j_end] = x[j_end] + carry
    x[i] = 0L
  }
  let mut carry = 0L
  for j in 0..<32 {
    x[j] = x[j] + carry - (x[31] >> 4) * order_l[j]
    carry = x[j] >> 8
    x[j] = x[j] & 255L
  }
  for j in 0..<32 {
    x[j] = x[j] - carry * order_l[j]
  }
  let r = FixedArray::make(32, b'\x00')
  for i in 0..<32 {
    if i < 31 {
      x[i + 1] = x[i + 1] + (x[i] >> 8)
    }
    r[i] = (x[i] & 255L).to_byte()
  }
  Bytes::from_array(r)
}

///|
fn reduce_64(h : Bytes) -> Bytes {
  let x = FixedArray::make(64, 0L)
  for i in 0..<64 {
    x[i] = h[i].to_int64()
  }
  mod_l(x)
}

///|
/// Derive the 32-byte Ed25519 public key from a 32-byte secret seed.
pub fn public_key_from_seed(seed : Bytes) -> Bytes raise Ed25519Error {
  if seed.length() != 32 {
    raise InvalidSeedLength(seed.length())
  }
  let d = sha512(seed).to_fixedarray()
  d[0] = (d[0].to_int() & 248).to_byte()
  d[31] = ((d[31].to_int() & 127) | 64).to_byte()
  let scalar = Bytes::from_array(d)[:32].to_owned()
  point_pack(scalarbase(scalar))
}

///|
/// Sign a message using a 32-byte Ed25519 seed, returning the 64-byte RFC 8032 signature.
pub fn sign(seed : Bytes, message : Bytes) -> Bytes raise Ed25519Error {
  if seed.length() != 32 {
    raise InvalidSeedLength(seed.length())
  }
  let d = sha512(seed).to_fixedarray()
  d[0] = (d[0].to_int() & 248).to_byte()
  d[31] = ((d[31].to_int() & 127) | 64).to_byte()
  let d_bytes = Bytes::from_array(d)
  let scalar_a = d_bytes[:32].to_owned()
  let prefix = d_bytes[32:64].to_owned()
  let pub_key = point_pack(scalarbase(scalar_a))
  // r = SHA-512(prefix || message) mod L
  let h1 = Sha512::new()
  h1.update(prefix)
  h1.update(message)
  let r_scalar = reduce_64(h1.finalize())
  let r_bytes = point_pack(scalarbase(r_scalar))
  // k = SHA-512(R || A || message) mod L
  let h2 = Sha512::new()
  h2.update(r_bytes)
  h2.update(pub_key)
  h2.update(message)
  let k_scalar = reduce_64(h2.finalize())
  // S = (r + k * a) mod L
  let x = FixedArray::make(64, 0L)
  for i in 0..<32 {
    x[i] = r_scalar[i].to_int64()
  }
  for i in 0..<32 {
    for j in 0..<32 {
      x[i + j] = x[i + j] + k_scalar[i].to_int64() * scalar_a[j].to_int64()
    }
  }
  let s_bytes = mod_l(x)
  let sig = FixedArray::make(64, b'\x00')
  for i in 0..<32 {
    sig[i] = r_bytes[i]
    sig[i + 32] = s_bytes[i]
  }
  Bytes::from_array(sig)
}

///|
/// Strictly verify a 64-byte Ed25519 signature against a 32-byte public key and message.
/// Enforces canonical S < L and canonical point encodings per RFC 8032.
pub fn verify(
  public_key : Bytes,
  message : Bytes,
  signature : Bytes,
) -> Bool raise Ed25519Error {
  if public_key.length() != 32 {
    raise InvalidPublicKeyLength(public_key.length())
  }
  if signature.length() != 64 {
    raise InvalidSignatureLength(signature.length())
  }
  let r_bytes = signature[:32].to_owned()
  let s_bytes = signature[32:64].to_owned()
  if !is_canonical_y(r_bytes) || !is_canonical_scalar(s_bytes) {
    return false
  }
  let neg_a = match point_unpack_neg(public_key) {
    Some(pt) => pt
    None => return false
  }
  let h = Sha512::new()
  h.update(r_bytes)
  h.update(public_key)
  h.update(message)
  let k_scalar = reduce_64(h.finalize())
  let sb = scalarbase(s_bytes)
  let ka = scalarmult(neg_a, k_scalar)
  let check_r = point_pack(point_add(sb, ka))
  let mut diff = 0
  for i in 0..<32 {
    diff = diff | (check_r[i].to_int() ^ r_bytes[i].to_int())
  }
  diff == 0
}
