///|
test "verify_with_keyring selects right maintainer key and rejects unknown keys" {
  let sk1 = @moon_minisign.SecretKey::from_seed(
    Bytes::makei(32, fn(i) { (1 + i).to_byte() }),
    b"\x01\x01\x01\x01\x01\x01\x01\x01",
  )
  let sk2 = @moon_minisign.SecretKey::from_seed(
    Bytes::makei(32, fn(i) { (50 + i).to_byte() }),
    b"\x02\x02\x02\x02\x02\x02\x02\x02",
  )
  let sk3 = @moon_minisign.SecretKey::from_seed(
    Bytes::makei(32, fn(i) { (99 + i).to_byte() }),
    b"\x03\x03\x03\x03\x03\x03\x03\x03",
  )
  let ring = [sk1.public_key(), sk2.public_key()]
  let data = b"signed package tarball"
  let sig2 = sk2.sign(data, trusted_comment="signed-by-maintainer-2")
  assert_false(sk1.public_key().matches_signature(sig2))
  assert_true(sk2.public_key().matches_signature(sig2))
  let (matched_pk, tc) = @moon_minisign.verify_with_keyring(ring, sig2, data)
  assert_eq(matched_pk, sk2.public_key())
  assert_eq(tc, "signed-by-maintainer-2")
  // Signature from key outside the ring fails with KeyIdMismatch
  let sig3 = sk3.sign(data, trusted_comment="untrusted")
  let r = Ok(@moon_minisign.verify_with_keyring(ring, sig3, data)) catch {
    e => Err(e)
  }
  assert_true(r is Err(@moon_minisign.KeyIdMismatch))
}

///|
test "SecretKey::reencrypt rotates passphrase while preserving keypair" {
  let sk = @moon_minisign.SecretKey::from_seed(
    Bytes::makei(32, fn(i) { (0x20 + i).to_byte() }),
    b"\x10\x20\x30\x40\x50\x60\x70\x80",
  )
  let salt1 = Bytes::makei(32, fn(i) { (0x11 + i).to_byte() })
  let salt2 = Bytes::makei(32, fn(i) { (0x77 + i).to_byte() })
  let box1 = sk.to_box_encrypted(
    "old-pass",
    salt1,
    opslimit=32768UL,
    memlimit=1048576UL,
  )
  // Rotate to new passphrase
  let box2 = @moon_minisign.SecretKey::reencrypt(
    box1,
    old_password="old-pass",
    "new-pass",
    salt2,
    opslimit=32768UL,
    memlimit=1048576UL,
  )
  let sk_after = @moon_minisign.SecretKey::from_box(box2, password="new-pass")
  assert_eq(sk_after, sk)
  // Old password no longer decrypts rotated box
  let r_old = Ok(@moon_minisign.SecretKey::from_box(box2, password="old-pass")) catch {
    e => Err(e)
  }
  assert_true(r_old is Err(@moon_minisign.InvalidChecksum))
  // Strip password to unencrypted box
  let plain_box = @moon_minisign.SecretKey::reencrypt(
    box2,
    old_password="new-pass",
    "",
    salt2,
  )
  assert_eq(@moon_minisign.SecretKey::from_box(plain_box), sk)
}
