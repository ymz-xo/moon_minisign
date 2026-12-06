///|
test "streaming PrehashSigner and PrehashVerifier match one-shot signing" {
  let seed = Bytes::makei(32, fn(i) { (0x10 + i).to_byte() })
  let key_id = b"\xaa\xbb\xcc\xdd\x11\x22\x33\x44"
  let sk = @moon_minisign.SecretKey::from_seed(seed, key_id)
  let pk = sk.public_key()
  let c1 = b"first chunk of a large release archive, "
  let c2 = Bytes::makei(512, fn(i) { (i & 0xFF).to_byte() })
  let c3 = b" and final trailing bytes!"
  // Streaming sign
  let signer = @moon_minisign.PrehashSigner::new()
  signer.update(c1)
  signer.update(c2)
  signer.update(c3)
  let stream_sig = signer.sign(
    sk,
    trusted_comment="stream:ok",
    untrusted_comment="stream test",
  )
  // Build full contiguous payload for one-shot comparison
  let full = FixedArray::make(c1.length() + c2.length() + c3.length(), b'\x00')
  let mut pos = 0
  for i in 0..<c1.length() {
    full[pos] = c1[i]
    pos += 1
  }
  for i in 0..<c2.length() {
    full[pos] = c2[i]
    pos += 1
  }
  for i in 0..<c3.length() {
    full[pos] = c3[i]
    pos += 1
  }
  let full_bytes = Bytes::from_array(full)
  let oneshot_sig = sk.sign(
    full_bytes,
    prehashed=true,
    trusted_comment="stream:ok",
    untrusted_comment="stream test",
  )
  assert_eq(stream_sig.to_box(), oneshot_sig.to_box())
  // Streaming verify in different chunk boundaries
  let verifier = @moon_minisign.PrehashVerifier::new()
  verifier.update(full_bytes[:100].to_owned())
  verifier.update(full_bytes[100:350].to_owned())
  verifier.update(full_bytes[350:].to_owned())
  assert_eq(verifier.verify(pk, oneshot_sig), "stream:ok")
  // Streaming verifier rejects legacy non-prehashed signatures
  let legacy_sig = sk.sign(full_bytes, prehashed=false)
  let v2 = @moon_minisign.PrehashVerifier::new()
  v2.update(full_bytes)
  let r = Ok(v2.verify(pk, legacy_sig)) catch { e => Err(e) }
  assert_true(r is Err(@moon_minisign.LegacySignatureDisallowed))
}

///|
test "PrehashVerifier::verify_with_keyring handles multi-key rings, key-id collisions, and tampering" {
  let shared_kid = b"\xde\xad\xbe\xef\x01\x02\x03\x04"
  let sk_collide_1 = @moon_minisign.SecretKey::from_seed(
    Bytes::makei(32, fn(i) { (1 + i).to_byte() }),
    shared_kid,
  )
  let sk_collide_2 = @moon_minisign.SecretKey::from_seed(
    Bytes::makei(32, fn(i) { (80 + i).to_byte() }),
    shared_kid,
  )
  let sk_other = @moon_minisign.SecretKey::from_seed(
    Bytes::makei(32, fn(i) { (150 + i).to_byte() }),
    b"\x99\x88\x77\x66\x55\x44\x33\x22",
  )
  let ring = [
    sk_collide_1.public_key(),
    sk_collide_2.public_key(),
    sk_other.public_key(),
  ]
  let part1 = Bytes::makei(129, fn(i) { ((i * 3) & 0xFF).to_byte() })
  let part2 = Bytes::makei(257, fn(i) { ((i * 7) & 0xFF).to_byte() })
  // Sign with second colliding key using PrehashSigner
  let signer = @moon_minisign.PrehashSigner::new()
  signer.update(part1)
  signer.update(part2)
  let sig = signer.sign(sk_collide_2, trusted_comment="maintainer:collide2")
  // Verify streaming against ring (falls through sk_collide_1 to sk_collide_2)
  let v_ok = @moon_minisign.PrehashVerifier::new()
  v_ok.update(part1)
  v_ok.update(part2)
  let (matched_pk, tc) = v_ok.verify_with_keyring(ring, sig)
  assert_eq(matched_pk, sk_collide_2.public_key())
  assert_eq(tc, "maintainer:collide2")
  // Unknown key ID rejected
  let sk_unknown = @moon_minisign.SecretKey::from_seed(
    Bytes::makei(32, fn(i) { (200 + i).to_byte() }),
    b"\x11\x11\x11\x11\x22\x22\x22\x22",
  )
  let sig_unknown = sk_unknown.sign(part1, prehashed=true)
  let v_unk = @moon_minisign.PrehashVerifier::new()
  v_unk.update(part1)
  let r_unk = Ok(v_unk.verify_with_keyring(ring, sig_unknown)) catch {
    e => Err(e)
  }
  assert_true(r_unk is Err(@moon_minisign.KeyIdMismatch))
  // Corrupted payload chunk rejected
  let v_bad = @moon_minisign.PrehashVerifier::new()
  v_bad.update(part1)
  v_bad.update(b"corrupted")
  let r_bad = Ok(v_bad.verify_with_keyring(ring, sig)) catch { e => Err(e) }
  assert_true(r_bad is Err(@moon_minisign.InvalidSignature))
  // Corrupted trusted comment rejected
  let tampered_sig = @moon_minisign.Signature::from_box(
    sig.to_box().replace(old="maintainer:collide2", new="maintainer:evil"),
  )
  let v_tc = @moon_minisign.PrehashVerifier::new()
  v_tc.update(part1)
  v_tc.update(part2)
  let r_tc = Ok(v_tc.verify_with_keyring(ring, tampered_sig)) catch {
    e => Err(e)
  }
  assert_true(r_tc is Err(@moon_minisign.InvalidTrustedCommentSignature))
  // Legacy signature rejected in streaming keyring mode
  let legacy_sig = sk_other.sign(part1, prehashed=false)
  let v_leg = @moon_minisign.PrehashVerifier::new()
  v_leg.update(part1)
  let r_leg = Ok(v_leg.verify_with_keyring(ring, legacy_sig)) catch {
    e => Err(e)
  }
  assert_true(r_leg is Err(@moon_minisign.LegacySignatureDisallowed))
}
