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
