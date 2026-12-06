///|
test "bench BLAKE2b-512 (64 KiB)" (it : @bench.T) {
  let payload = Bytes::makei(65536, fn(i) { ((i * 31) & 0xFF).to_byte() })
  it.bench(fn() { it.keep(@moon_minisign.blake2b_512(payload)) })
}

///|
test "bench Minisign prehashed sign (4 KiB)" (it : @bench.T) {
  let sk = try! @moon_minisign.SecretKey::from_seed(
    Bytes::makei(32, fn(i) { (i + 1).to_byte() }),
    b"\x01\x23\x45\x67\x89\xab\xcd\xef",
  )
  let payload = Bytes::makei(4096, fn(i) { ((i * 17) & 0xFF).to_byte() })
  it.bench(fn() {
    it.keep(
      try! sk.sign(payload, prehashed=true, trusted_comment="bench:sign-4k"),
    )
  })
}

///|
test "bench Minisign prehashed verify (4 KiB)" (it : @bench.T) {
  let sk = try! @moon_minisign.SecretKey::from_seed(
    Bytes::makei(32, fn(i) { (i + 1).to_byte() }),
    b"\x01\x23\x45\x67\x89\xab\xcd\xef",
  )
  let pk = sk.public_key()
  let payload = Bytes::makei(4096, fn(i) { ((i * 17) & 0xFF).to_byte() })
  let sig = try! sk.sign(
    payload,
    prehashed=true,
    trusted_comment="bench:verify-4k",
  )
  it.bench(fn() { it.keep(try! pk.verify(payload, sig)) })
}

///|
test "bench streaming PrehashVerifier (64 KiB in 4 KiB chunks)" (it : @bench.T) {
  let sk = try! @moon_minisign.SecretKey::from_seed(
    Bytes::makei(32, fn(i) { (i + 1).to_byte() }),
    b"\x01\x23\x45\x67\x89\xab\xcd\xef",
  )
  let pk = sk.public_key()
  let chunk = Bytes::makei(4096, fn(i) { ((i * 13) & 0xFF).to_byte() })
  let signer = @moon_minisign.PrehashSigner::new()
  for _ in 0..<16 {
    signer.update(chunk)
  }
  let sig = try! signer.sign(sk, trusted_comment="bench:stream-64k")
  it.bench(fn() {
    let verifier = @moon_minisign.PrehashVerifier::new()
    for _ in 0..<16 {
      verifier.update(chunk)
    }
    it.keep(try! verifier.verify(pk, sig))
  })
}

///|
test "bench SecretKey scrypt encrypt + decrypt (opslimit=32768, memlimit=1 MiB)" (
  it : @bench.T,
) {
  let sk = try! @moon_minisign.SecretKey::from_seed(
    Bytes::makei(32, fn(i) { (i + 1).to_byte() }),
    b"\x01\x23\x45\x67\x89\xab\xcd\xef",
  )
  let salt = Bytes::makei(32, fn(i) { (0xA0 + i).to_byte() })
  it.bench(fn() {
    let enc = try! sk.to_box_encrypted(
      "bench-password",
      salt,
      opslimit=32768UL,
      memlimit=1048576UL,
    )
    it.keep(
      try! @moon_minisign.SecretKey::from_box(enc, password="bench-password"),
    )
  })
}
