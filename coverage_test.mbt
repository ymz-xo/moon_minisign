///|
test "coverage: keyring collision fallback and failure propagation" {
  let shared_kid = b"\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11"
  let sk1 = @moon_minisign.SecretKey::from_seed(
    Bytes::makei(32, fn(i) { (10 + i).to_byte() }),
    shared_kid,
  )
  let sk2 = @moon_minisign.SecretKey::from_seed(
    Bytes::makei(32, fn(i) { (70 + i).to_byte() }),
    shared_kid,
  )
  let ring = [sk1.public_key(), sk2.public_key()]
  let data = b"keyring-collision-payload"
  let sig2 = sk2.sign(data, trusted_comment="second-key")
  // First key shares key_id but fails verification -> falls through to sk2
  let (matched, tc) = @moon_minisign.verify_with_keyring(ring, sig2, data)
  assert_eq(matched, sk2.public_key())
  assert_eq(tc, "second-key")
  // Tampered data fails all matching keys and raises InvalidSignature
  let r_bad = Ok(
    @moon_minisign.verify_with_keyring(ring, sig2, b"wrong-payload"),
  ) catch {
    e => Err(e)
  }
  assert_true(r_bad is Err(@moon_minisign.InvalidSignature))
}

///|
test "coverage: PrehashVerifier error paths and wildcard zero key_id" {
  let seed = Bytes::makei(32, fn(i) { (0x21 + i).to_byte() })
  let sk = @moon_minisign.SecretKey::from_seed(
    seed, b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11",
  )
  let pk = sk.public_key()
  let other_pk = @moon_minisign.SecretKey::from_seed(
    seed, b"\x11\x22\x33\x44\x55\x66\x77\x88",
  ).public_key()
  let wild_pk = @moon_minisign.SecretKey::from_seed(
    seed, b"\x00\x00\x00\x00\x00\x00\x00\x00",
  ).public_key()
  let data = b"prehash-coverage-data"
  let sig = sk.sign(data, prehashed=true, trusted_comment="é±Ω-prehash")
  // Wildcard all-zero key_id verifies regardless of sig key_id
  let v_wild = @moon_minisign.PrehashVerifier::new()
  v_wild.update(data)
  assert_eq(v_wild.verify(wild_pk, sig), "é±Ω-prehash")
  // Wrong key ID -> KeyIdMismatch
  let v_kid = @moon_minisign.PrehashVerifier::new()
  v_kid.update(data)
  let r_kid = Ok(v_kid.verify(other_pk, sig)) catch { e => Err(e) }
  assert_true(r_kid is Err(@moon_minisign.KeyIdMismatch))
  // Wrong data -> InvalidSignature
  let v_data = @moon_minisign.PrehashVerifier::new()
  v_data.update(b"mutated")
  let r_data = Ok(v_data.verify(pk, sig)) catch { e => Err(e) }
  assert_true(r_data is Err(@moon_minisign.InvalidSignature))
  // Tampered trusted comment -> InvalidTrustedCommentSignature
  let bad_tc_sig = @moon_minisign.Signature::from_box(
    sig.to_box().replace(old="é±Ω-prehash", new="tampered"),
  )
  let v_tc = @moon_minisign.PrehashVerifier::new()
  v_tc.update(data)
  let r_tc = Ok(v_tc.verify(pk, bad_tc_sig)) catch { e => Err(e) }
  assert_true(r_tc is Err(@moon_minisign.InvalidTrustedCommentSignature))
}

///|
test "coverage: Signature, PublicKey, SecretKey error branches and accessors" {
  let seed = Bytes::makei(32, fn(i) { (0x33 + i).to_byte() })
  let kid = b"\x01\x02\x03\x04\x05\x06\x07\x08"
  let sk = @moon_minisign.SecretKey::from_seed(seed, kid)
  let pk = sk.public_key()
  let sig = sk.sign(
    b"accessor-check",
    prehashed=true,
    trusted_comment="latin-2byte:é±Ω",
    untrusted_comment="u-comment",
  )
  // Exercise accessors and blake2b_256 helper
  assert_eq(sk.key_id_bytes(), kid)
  assert_eq(pk.key_id_bytes(), kid)
  assert_eq(pk.raw_bytes().length(), 32)
  assert_eq(sig.key_id_bytes(), kid)
  assert_eq(sig.key_id_hex(), pk.key_id_hex())
  assert_eq(sig.untrusted_comment(), "u-comment")
  assert_eq(sig.trusted_comment(), "latin-2byte:é±Ω")
  assert_eq(@moon_minisign.blake2b_256(b"coverage").length(), 32)
  // No trailing newline & trailing empty lines in split_lines_trimmed
  let sig_box = sig.to_box()
  let no_nl = sig_box[:sig_box.length() - 1].to_owned()
  assert_eq(@moon_minisign.Signature::from_box(no_nl), sig)
  assert_eq(@moon_minisign.Signature::from_box("\{sig_box}\n\n"), sig)
  // Signature::from_box negative cases
  let lines = sig_box.split("\n").map(fn(v) { v.to_owned() }).collect()
  let r_s1 = Ok(
    @moon_minisign.Signature::from_box(
      "bad prefix\n\{lines[1]}\n\{lines[2]}\n\{lines[3]}\n",
    ),
  ) catch {
    e => Err(e)
  }
  assert_true(r_s1 is Err(@moon_minisign.InvalidSignatureFormat(_)))
  let r_s2 = Ok(
    @moon_minisign.Signature::from_box(
      "\{lines[0]}\n!!!not-b64!!!\n\{lines[2]}\n\{lines[3]}\n",
    ),
  ) catch {
    e => Err(e)
  }
  assert_true(r_s2 is Err(@moon_minisign.InvalidSignatureFormat(_)))
  let r_s3 = Ok(
    @moon_minisign.Signature::from_box(
      "\{lines[0]}\nAAAA\n\{lines[2]}\n\{lines[3]}\n",
    ),
  ) catch {
    e => Err(e)
  }
  assert_true(r_s3 is Err(@moon_minisign.InvalidSignatureFormat(_)))
  // Wrong signature algorithm tag ("RS" instead of "ED"/"Ed", 74 bytes base64)
  let bad_alg_sig = "UlM" + lines[1][3:].to_owned()
  let r_s4 = Ok(
    @moon_minisign.Signature::from_box(
      "\{lines[0]}\n\{bad_alg_sig}\n\{lines[2]}\n\{lines[3]}\n",
    ),
  ) catch {
    e => Err(e)
  }
  assert_true(r_s4 is Err(@moon_minisign.UnsupportedAlgorithm(_)))
  let r_s5 = Ok(
    @moon_minisign.Signature::from_box(
      "\{lines[0]}\n\{lines[1]}\nbad tc prefix\n\{lines[3]}\n",
    ),
  ) catch {
    e => Err(e)
  }
  assert_true(r_s5 is Err(@moon_minisign.InvalidSignatureFormat(_)))
  let r_s6 = Ok(
    @moon_minisign.Signature::from_box(
      "\{lines[0]}\n\{lines[1]}\n\{lines[2]}\n!!!bad-b64!!!\n",
    ),
  ) catch {
    e => Err(e)
  }
  assert_true(r_s6 is Err(@moon_minisign.InvalidSignatureFormat(_)))
  let r_s7 = Ok(
    @moon_minisign.Signature::from_box(
      "\{lines[0]}\n\{lines[1]}\n\{lines[2]}\nAAAA\n",
    ),
  ) catch {
    e => Err(e)
  }
  assert_true(r_s7 is Err(@moon_minisign.InvalidSignatureFormat(_)))
  // PublicKey negative cases
  let r_pk1 = Ok(@moon_minisign.PublicKey::from_base64("AAAA")) catch {
    e => Err(e)
  }
  assert_true(r_pk1 is Err(@moon_minisign.InvalidPublicKeyFormat(_)))
  let bad_pk_alg = "UlM" + pk.to_base64()[3:].to_owned()
  let r_pk2 = Ok(@moon_minisign.PublicKey::from_base64(bad_pk_alg)) catch {
    e => Err(e)
  }
  assert_true(r_pk2 is Err(@moon_minisign.UnsupportedAlgorithm(_)))
  let r_pk3 = Ok(@moon_minisign.PublicKey::from_box("bad\n\{pk.to_base64()}\n")) catch {
    e => Err(e)
  }
  assert_true(r_pk3 is Err(@moon_minisign.InvalidPublicKeyFormat(_)))
  // SecretKey negative & edge cases
  let r_sk1 = Ok(@moon_minisign.SecretKey::from_seed(seed, b"\x01\x02")) catch {
    e => Err(e)
  }
  assert_true(r_sk1 is Err(@moon_minisign.InvalidKeyId))
  let r_sk2 = Ok(@moon_minisign.SecretKey::from_seed(b"\x01\x02", kid)) catch {
    e => Err(e)
  }
  assert_true(r_sk2 is Err(@moon_minisign.CryptoError(_)))
  let r_sk3 = Ok(@moon_minisign.SecretKey::from_box("only-one-line\n")) catch {
    e => Err(e)
  }
  assert_true(r_sk3 is Err(@moon_minisign.InvalidSecretKeyFormat(_)))
  let r_sk4 = Ok(
    @moon_minisign.SecretKey::from_box("untrusted comment: x\n!!!bad!!!\n"),
  ) catch {
    e => Err(e)
  }
  assert_true(r_sk4 is Err(@moon_minisign.InvalidSecretKeyFormat(_)))
  let r_sk5 = Ok(
    @moon_minisign.SecretKey::from_box("untrusted comment: x\nAAAA\n"),
  ) catch {
    e => Err(e)
  }
  assert_true(r_sk5 is Err(@moon_minisign.InvalidSecretKeyFormat(_)))
  // SecretKey::to_box_encrypted error branches
  let salt = Bytes::makei(32, fn(i) { (0x55 + i).to_byte() })
  let r_enc1 = Ok(sk.to_box_encrypted("", salt)) catch { e => Err(e) }
  assert_true(r_enc1 is Err(@moon_minisign.MissingPassword))
  let r_enc2 = Ok(sk.to_box_encrypted("pw", b"\x01\x02\x03")) catch {
    e => Err(e)
  }
  assert_true(r_enc2 is Err(@moon_minisign.InvalidSecretKeyFormat(_)))
  // Malformed headers on 158-byte SecretKey boxes (bad alg, bad KDF, bad checksum)
  let unenc = sk.to_box_unencrypted()
  let sk_lines = unenc.split("\n").map(fn(v) { v.to_owned() }).collect()
  let bad_sk_alg = "UlM" + sk_lines[1][3:].to_owned()
  let r_sk6 = Ok(
    @moon_minisign.SecretKey::from_box("\{sk_lines[0]}\n\{bad_sk_alg}\n"),
  ) catch {
    e => Err(e)
  }
  assert_true(r_sk6 is Err(@moon_minisign.UnsupportedAlgorithm(_)))
  // Flip KDF byte (raw[2..4]) via base64 char index 3 ("RWQA" -> "RWQB")
  let bad_sk_kdf = sk_lines[1][:3].to_owned() + "B" + sk_lines[1][4:].to_owned()
  let r_sk7 = Ok(
    @moon_minisign.SecretKey::from_box("\{sk_lines[0]}\n\{bad_sk_kdf}\n"),
  ) catch {
    e => Err(e)
  }
  assert_true(r_sk7 is Err(@moon_minisign.UnsupportedKdf(_)))
  // Flip checksum alg byte (raw[4..6]) via base64 char index 6
  let bad_sk_ck = sk_lines[1][:6].to_owned() + "A" + sk_lines[1][7:].to_owned()
  let r_sk8 = Ok(
    @moon_minisign.SecretKey::from_box("\{sk_lines[0]}\n\{bad_sk_ck}\n"),
  ) catch {
    e => Err(e)
  }
  assert_true(r_sk8 is Err(@moon_minisign.UnsupportedChecksum(_)))
  // Flip embedded public key byte in unencrypted key -> mismatch with seed
  let last_idx = sk_lines[1].length() - 60
  let flipped_ch = if sk_lines[1][last_idx] == 'A' { "B" } else { "A" }
  let bad_sk_pk = sk_lines[1][:last_idx].to_owned() +
    flipped_ch +
    sk_lines[1][last_idx + 1:].to_owned()
  let r_sk9 = Ok(
    @moon_minisign.SecretKey::from_box("\{sk_lines[0]}\n\{bad_sk_pk}\n"),
  ) catch {
    e => Err(e)
  }
  assert_true(r_sk9 is Err(@moon_minisign.InvalidSecretKeyFormat(_)))
}
