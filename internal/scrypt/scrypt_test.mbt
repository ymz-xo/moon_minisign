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
test "sha256 and hmac_sha256 official vectors" {
  assert_eq(
    to_hex(@scrypt.sha256(b"")),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  )
  assert_eq(
    to_hex(@scrypt.sha256(b"abc")),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  )
  // RFC 4231 Test Case 2
  assert_eq(
    to_hex(@scrypt.hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
  )
}

///|
test "rfc7914 section 12 scrypt test vector 1 (N=16, r=1, p=1)" {
  let dk = @scrypt.scrypt(b"", b"", 16, 1, 1, 64)
  assert_eq(
    to_hex(dk),
    "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906",
  )
}

///|
test "rfc7914 section 12 scrypt test vector 2 (N=1024, r=8, p=16)" {
  let dk = @scrypt.scrypt(b"password", b"NaCl", 1024, 8, 16, 64)
  assert_eq(
    to_hex(dk),
    "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640",
  )
}

///|
test "rfc7914 section 12 scrypt test vector 3 (N=16384, r=8, p=1)" {
  let dk = @scrypt.scrypt(b"pleaseletmein", b"SodiumChloride", 16384, 8, 1, 64)
  assert_eq(
    to_hex(dk),
    "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887",
  )
}

///|
test "libsodium pickparams interactive and sensitive presets" {
  // Interactive: opslimit=524288, memlimit=16777216 -> N=2^14, r=8, p=1
  let (n1, r1, p1) = @scrypt.libsodium_pickparams(524288UL, 16777216UL)
  assert_eq((n1, r1, p1), (14, 8, 1))
  // Sensitive (Minisign default): opslimit=33554432, memlimit=1073741824 -> N=2^20, r=8, p=1
  let (n2, r2, p2) = @scrypt.libsodium_pickparams(33554432UL, 1073741824UL)
  assert_eq((n2, r2, p2), (20, 8, 1))
  // Minimum floor test
  let (n3, r3, p3) = @scrypt.libsodium_pickparams(1000UL, 1048576UL)
  assert_eq((n3, r3, p3), (10, 8, 1))
}
