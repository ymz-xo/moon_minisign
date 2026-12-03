///|
fn to_hex(bytes : Bytes) -> String {
  let hex = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
  ]
  let buf = StringBuilder(capacity=bytes.length() * 2)
  for i in 0..<bytes.length() {
    let b = bytes[i].to_int()
    buf.write_char(hex[(b >> 4) & 0xF])
    buf.write_char(hex[b & 0xF])
  }
  buf.to_string()
}

///|
test "blake2b-512 rfc7693 official vectors" {
  // Empty string
  assert_eq(
    to_hex(@blake2b.hash_512(b"")),
    "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce",
  )
  // RFC 7693 Appendix A: "abc"
  assert_eq(
    to_hex(@blake2b.hash_512(b"abc")),
    "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
  )
}

///|
test "blake2b-256 standard vectors" {
  assert_eq(
    to_hex(@blake2b.hash_256(b"")),
    "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8",
  )
  assert_eq(
    to_hex(@blake2b.hash_256(b"abc")),
    "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319",
  )
}

///|
test "blake2b streaming and multi-block" {
  let h = @blake2b.Hasher::new(out_len=64)
  h.update(b"The quick brown fox ")
  h.update(b"jumps over the lazy dog")
  let stream_digest = h.finalize()
  let oneshot_digest = @blake2b.hash_512(
    b"The quick brown fox jumps over the lazy dog",
  )
  assert_eq(stream_digest, oneshot_digest)
  assert_eq(
    to_hex(oneshot_digest),
    "a8add4bdddfd93e4877d2746e62817b116364a1fa7bc148d95090bc7333b3673f82401cf7aa2e4cb1ecd90296e3f14cb5413f8ed77be73045b13914cdcd6a918",
  )
  // Multi-block (> 128 bytes)
  let big = Bytes::makei(300, fn(i) { (i & 0xFF).to_byte() })
  let h2 = @blake2b.Hasher::new(out_len=64)
  h2.update(big[:100].to_owned())
  h2.update(big[100:250].to_owned())
  h2.update(big[250:].to_owned())
  assert_eq(h2.finalize(), @blake2b.hash_512(big))
}

///|
test "blake2b keyed and parameter validation" {
  let r1 = Ok(@blake2b.hash(b"abc", out_len=0)) catch { e => Err(e) }
  assert_true(r1 is Err(@blake2b.InvalidDigestLength(0)))
  let r2 = Ok(@blake2b.hash(b"abc", out_len=65)) catch { e => Err(e) }
  assert_true(r2 is Err(@blake2b.InvalidDigestLength(65)))
  // Keyed BLAKE2b-512 with key "key" and data "abc"
  let k = @blake2b.hash(b"abc", out_len=32, key=b"key")
  assert_eq(k.length(), 32)
}
