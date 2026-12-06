///|
fn sample_seed() -> Bytes {
  Bytes::makei(32, fn(i) { (i + 1).to_byte() })
}

///|
fn sample_key_id() -> Bytes {
  b"\x01\x23\x45\x67\x89\xab\xcd\xef"
}

///|
fn sample_salt() -> Bytes {
  Bytes::makei(32, fn(i) { (0xA0 + i).to_byte() })
}

///|
test "roundtrip prehashed and legacy sign + verify" {
  let sk = @moon_minisign.SecretKey::from_seed(sample_seed(), sample_key_id())
  let pk = sk.public_key()
  assert_eq(pk.key_id_hex(), "EFCDAB8967452301")
  let data = b"Hello, MoonBit Minisign!"
  // Prehashed (ED) mode
  let sig = sk.sign(
    data,
    prehashed=true,
    trusted_comment="timestamp:1700000000\tfile:hello.txt",
    untrusted_comment="signature from moon_minisign",
  )
  assert_true(sig.is_prehashed())
  let sig_box = sig.to_box()
  let pk_box = pk.to_box()
  let tc = @moon_minisign.verify_with_pk_box(pk_box, sig_box, data)
  assert_eq(tc, "timestamp:1700000000\tfile:hello.txt")
  let tc2 = @moon_minisign.verify_with_base64_pk(pk.to_base64(), sig_box, data)
  assert_eq(tc2, tc)
  // Legacy (Ed) mode
  let legacy_sig = sk.sign(
    data,
    prehashed=false,
    trusted_comment="legacy comment",
  )
  assert_false(legacy_sig.is_prehashed())
  let tc_legacy = pk.verify(data, legacy_sig, allow_legacy=true)
  assert_eq(tc_legacy, "legacy comment")
  let rejected_legacy = Ok(pk.verify(data, legacy_sig, allow_legacy=false)) catch {
    e => Err(e)
  }
  assert_true(rejected_legacy is Err(@moon_minisign.LegacySignatureDisallowed))
}

///|
test "detect tampered data, tampered trusted comment, and wrong key id" {
  let sk = @moon_minisign.SecretKey::from_seed(sample_seed(), sample_key_id())
  let pk = sk.public_key()
  let data = b"critical release tarball bytes"
  let sig = sk.sign(data, trusted_comment="file:release.tar.gz")
  let sig_box = sig.to_box()
  // Tampered file content
  let r_data = Ok(
    @moon_minisign.verify_with_pk_box(pk.to_box(), sig_box, b"tampered"),
  ) catch {
    e => Err(e)
  }
  assert_true(r_data is Err(@moon_minisign.InvalidSignature))
  // Tampered trusted comment
  let tampered_box = sig_box.replace(
    old="file:release.tar.gz",
    new="file:evil.tar.gz",
  )
  let r_tc = Ok(
    @moon_minisign.verify_with_pk_box(pk.to_box(), tampered_box, data),
  ) catch {
    e => Err(e)
  }
  assert_true(r_tc is Err(@moon_minisign.InvalidTrustedCommentSignature))
  // Untrusted comment modification is allowed by Minisign spec
  let modified_untrusted = sig_box.replace(
    old="signature from minisign secret key",
    new="edited untrusted comment",
  )
  let ok_tc = @moon_minisign.verify_with_pk_box(
    pk.to_box(),
    modified_untrusted,
    data,
  )
  assert_eq(ok_tc, "file:release.tar.gz")
  // Wrong key ID
  let other_sk = @moon_minisign.SecretKey::from_seed(
    sample_seed(),
    b"\x11\x22\x33\x44\x55\x66\x77\x88",
  )
  let r_kid = Ok(other_sk.public_key().verify(data, sig)) catch { e => Err(e) }
  assert_true(r_kid is Err(@moon_minisign.KeyIdMismatch))
}

///|
test "secret key unencrypted and scrypt-encrypted roundtrip" {
  let sk = @moon_minisign.SecretKey::from_seed(
    sample_seed(),
    sample_key_id(),
    untrusted_comment="test minisign key",
  )
  // Unencrypted (-W) roundtrip
  let unenc_box = sk.to_box_unencrypted()
  let sk_unenc = @moon_minisign.SecretKey::from_box(unenc_box)
  assert_eq(sk_unenc, sk)
  // Encrypted (Sc + B2) roundtrip with fast low-cost parameters for unit testing
  let enc_box = sk.to_box_encrypted(
    "correct-horse-battery-staple",
    sample_salt(),
    opslimit=32768UL,
    memlimit=1048576UL,
  )
  let sk_dec = @moon_minisign.SecretKey::from_box(
    enc_box,
    password="correct-horse-battery-staple",
  )
  assert_eq(sk_dec, sk)
  // Missing password rejected
  let r_nopw = Ok(@moon_minisign.SecretKey::from_box(enc_box)) catch {
    e => Err(e)
  }
  assert_true(r_nopw is Err(@moon_minisign.MissingPassword))
  // Wrong password rejected via BLAKE2b-256 checksum
  let r_wrong = Ok(
    @moon_minisign.SecretKey::from_box(enc_box, password="wrong-password"),
  ) catch {
    e => Err(e)
  }
  assert_true(r_wrong is Err(@moon_minisign.InvalidChecksum))
}

///|
test "official minisign documented public key parsing (jedisct1 docs)" {
  // Public key published on official https://jedisct1.github.io/minisign/
  let pk = @moon_minisign.PublicKey::from_base64(
    "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3",
  )
  assert_eq(pk.key_id_hex(), "E7620F1842B4E81F")
  assert_eq(
    pk.to_base64(),
    "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3",
  )
}

///|
test "boundary payload sizes, empty input, unicode comments, and bit-flip tamper checks" {
  let sk = @moon_minisign.SecretKey::from_seed(sample_seed(), sample_key_id())
  let pk = sk.public_key()
  // Empty payload in both ED (prehashed) and Ed (legacy) modes
  let empty_ed = sk.sign(
    b"",
    prehashed=true,
    trusted_comment="release:v0.2.0 🚀🔐 中文校验",
  )
  assert_eq(pk.verify(b"", empty_ed), "release:v0.2.0 🚀🔐 中文校验")
  let empty_legacy = sk.sign(b"", prehashed=false, trusted_comment="empty-ed")
  assert_eq(pk.verify(b"", empty_legacy, allow_legacy=true), "empty-ed")
  // BLAKE2b 128-byte block boundary sizes
  let sizes = [127, 128, 129, 256, 1024]
  for sz in sizes {
    let payload = Bytes::makei(sz, fn(i) { ((i * 31 + sz) & 0xFF).to_byte() })
    let sig = sk.sign(payload, prehashed=true, trusted_comment="size:\{sz}")
    assert_eq(
      @moon_minisign.verify_with_base64_pk(
        pk.to_base64(),
        sig.to_box(),
        payload,
      ),
      "size:\{sz}",
    )
    // Flip a single byte in payload -> InvalidSignature
    let bad = payload.to_fixedarray()
    bad[sz - 1] = (bad[sz - 1].to_int() ^ 0x01).to_byte()
    let r = Ok(pk.verify(Bytes::from_array(bad), sig)) catch { e => Err(e) }
    assert_true(r is Err(@moon_minisign.InvalidSignature))
  }
  // Flip a single character in primary signature line & global signature line
  let base_sig = sk.sign(b"bit-flip-target", trusted_comment="ok")
  let lines = base_sig
    .to_box()
    .split("\n")
    .map(fn(v) { v.to_owned() })
    .collect()
  let mut flipped_sig_line = ""
  let l1_chars = lines[1].to_array()
  l1_chars[20] = if l1_chars[20] == 'A' { 'B' } else { 'A' }
  for c in l1_chars {
    flipped_sig_line = flipped_sig_line + c.to_string()
  }
  let bad_sig_box = "\{lines[0]}\n\{flipped_sig_line}\n\{lines[2]}\n\{lines[3]}\n"
  let r_sig_flip = Ok(
    @moon_minisign.verify_with_base64_pk(
      pk.to_base64(),
      bad_sig_box,
      b"bit-flip-target",
    ),
  ) catch {
    e => Err(e)
  }
  assert_true(r_sig_flip is Err(@moon_minisign.InvalidSignature))
  let mut flipped_global_line = ""
  let l3_chars = lines[3].to_array()
  l3_chars[10] = if l3_chars[10] == 'A' { 'B' } else { 'A' }
  for c in l3_chars {
    flipped_global_line = flipped_global_line + c.to_string()
  }
  let bad_global_box = "\{lines[0]}\n\{lines[1]}\n\{lines[2]}\n\{flipped_global_line}\n"
  let r_global_flip = Ok(
    @moon_minisign.verify_with_base64_pk(
      pk.to_base64(),
      bad_global_box,
      b"bit-flip-target",
    ),
  ) catch {
    e => Err(e)
  }
  assert_true(
    r_global_flip is Err(@moon_minisign.InvalidTrustedCommentSignature),
  )
}
