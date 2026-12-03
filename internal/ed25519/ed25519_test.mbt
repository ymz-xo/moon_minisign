///|
fn from_hex(s : String) -> Bytes {
  let chars = s.to_array()
  let n = chars.length() / 2
  let out = FixedArray::make(n, b'\x00')
  fn hex_val(c : Char) -> Int32 {
    if c >= '0' && c <= '9' {
      c.to_int() - '0'.to_int()
    } else if c >= 'a' && c <= 'f' {
      c.to_int() - 'a'.to_int() + 10
    } else {
      c.to_int() - 'A'.to_int() + 10
    }
  }

  for i in 0..<n {
    out[i] = ((hex_val(chars[2 * i]) << 4) | hex_val(chars[2 * i + 1])).to_byte()
  }
  Bytes::from_array(out)
}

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
test "sha512 nist official vectors" {
  assert_eq(
    to_hex(@ed25519.sha512(b"")),
    "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
  )
  assert_eq(
    to_hex(@ed25519.sha512(b"abc")),
    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
  )
  assert_eq(
    to_hex(
      @ed25519.sha512(
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
      ),
    ),
    "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
  )
}

///|
test "rfc8032 section 7.1 test vector 1 (empty message)" {
  let seed = from_hex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
  )
  let expected_pk = from_hex(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
  )
  let expected_sig = from_hex(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
  )
  assert_eq(@ed25519.public_key_from_seed(seed), expected_pk)
  let sig = @ed25519.sign(seed, b"")
  assert_eq(sig, expected_sig)
  assert_true(@ed25519.verify(expected_pk, b"", sig))
  assert_false(@ed25519.verify(expected_pk, b"x", sig))
}

///|
test "rfc8032 section 7.1 test vector 2 (1-byte message)" {
  let seed = from_hex(
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
  )
  let expected_pk = from_hex(
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
  )
  let msg = from_hex("72")
  let expected_sig = from_hex(
    "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
  )
  assert_eq(@ed25519.public_key_from_seed(seed), expected_pk)
  let sig = @ed25519.sign(seed, msg)
  assert_eq(sig, expected_sig)
  assert_true(@ed25519.verify(expected_pk, msg, sig))
}

///|
test "rfc8032 section 7.1 test vector 3 (2-byte message)" {
  let seed = from_hex(
    "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
  )
  let expected_pk = from_hex(
    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
  )
  let msg = from_hex("af82")
  let expected_sig = from_hex(
    "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
  )
  assert_eq(@ed25519.public_key_from_seed(seed), expected_pk)
  let sig = @ed25519.sign(seed, msg)
  assert_eq(sig, expected_sig)
  assert_true(@ed25519.verify(expected_pk, msg, sig))
}

///|
test "ed25519 rejects tampered and non-canonical signatures" {
  let seed = from_hex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
  )
  let pk = @ed25519.public_key_from_seed(seed)
  let msg = b"hello minisign"
  let sig = @ed25519.sign(seed, msg)
  assert_true(@ed25519.verify(pk, msg, sig))
  // Flip one bit in signature
  let bad = sig.to_fixedarray()
  bad[63] = (bad[63].to_int() ^ 1).to_byte()
  assert_false(@ed25519.verify(pk, msg, Bytes::from_array(bad)))
  // Non-canonical S >= L (set top byte of S to 0x10 and rest to 0xff)
  let malleable = sig.to_fixedarray()
  for i in 32..<63 {
    malleable[i] = b'\xff'
  }
  malleable[63] = b'\x10'
  assert_false(@ed25519.verify(pk, msg, Bytes::from_array(malleable)))
}
