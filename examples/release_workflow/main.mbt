///|
/// Runnable cross-target example (`wasm`, `wasm-gc`, `js`, `native`) demonstrating
/// all 3 production scenarios from PROPOSAL.md with zero external C dependencies.
fn demo_release_workflow() -> Unit raise @minisign.MinisignError {
  println("=== moon_minisign: End-to-End Release Security Workflow ===")
  println("")

  // -------------------------------------------------------------------------
  // Scenario 1: Streaming Prehashed Signing & Verification of a Release Tarball
  // -------------------------------------------------------------------------
  println("[Scenario 1] Release tarball streaming prehash sign & verify")
  let alice_sk = @minisign.SecretKey::from_seed(
    Bytes::makei(32, fn(i) { (0x10 + i).to_byte() }),
    b"\xa1\xb2\xc3\xd4\x01\x02\x03\x04",
    untrusted_comment="alice release signing key",
  )
  let alice_pk = alice_sk.public_key()
  let chunk1 = b"PK\x03\x04moon_minisign-v0.2.0-release-header..."
  let chunk2 = Bytes::makei(4096, fn(i) { ((i * 17 + 3) & 0xFF).to_byte() })
  let chunk3 = b"...release-archive-trailer-sha-verified"

  let signer = @minisign.PrehashSigner::new()
  signer.update(chunk1)
  signer.update(chunk2)
  signer.update(chunk3)
  let release_sig = signer.sign(
    alice_sk,
    trusted_comment="timestamp:1764979200\tfile:moon_minisign-0.2.0.tar.gz\tchannel:stable",
    untrusted_comment="signed by Alice CI pipeline",
  )

  let verifier = @minisign.PrehashVerifier::new()
  verifier.update(chunk1)
  verifier.update(chunk2)
  verifier.update(chunk3)
  let verified_tc = verifier.verify(alice_pk, release_sig)
  println("  Key ID:           \{alice_pk.key_id_hex()}")
  println("  Trusted comment:  \{verified_tc}")

  // Verify tampered chunk is rejected
  let bad_verifier = @minisign.PrehashVerifier::new()
  bad_verifier.update(chunk1)
  bad_verifier.update(b"TAMPERED_MIRROR_BYTES")
  bad_verifier.update(chunk3)
  let tampered = Ok(bad_verifier.verify(alice_pk, release_sig)) catch {
    e => Err(e)
  }
  match tampered {
    Err(@minisign.InvalidSignature) =>
      println("  Tamper check:     OK (rejected modified mirror chunk)")
    _ => abort("expected tamper rejection")
  }
  println("")

  // -------------------------------------------------------------------------
  // Scenario 2: Multi-Maintainer Keyring Verification & Passphrase Rotation
  // -------------------------------------------------------------------------
  println(
    "[Scenario 2] Multi-maintainer keyring & secret key passphrase rotation",
  )
  let bob_sk = @minisign.SecretKey::from_seed(
    Bytes::makei(32, fn(i) { (0x50 + i).to_byte() }),
    b"\xb5\xb6\xb7\xb8\x05\x06\x07\x08",
    untrusted_comment="bob release signing key",
  )
  let bob_pk = bob_sk.public_key()
  let carol_sk = @minisign.SecretKey::from_seed(
    Bytes::makei(32, fn(i) { (0x90 + i).to_byte() }),
    b"\xc9\xca\xcb\xcc\x09\x0a\x0b\x0c",
    untrusted_comment="carol release signing key",
  )
  let carol_pk = carol_sk.public_key()

  let keyring_file = "# Organization trusted release maintainers\n" +
    bob_pk.to_box() +
    "\n" +
    carol_pk.to_box() +
    "\n# Alice bare Base64 public key\n" +
    alice_pk.to_base64() +
    "\n"
  let ring = @minisign.PublicKey::from_keyring_text(keyring_file)
  let stream_ring_verifier = @minisign.PrehashVerifier::new()
  stream_ring_verifier.update(chunk1)
  stream_ring_verifier.update(chunk2)
  stream_ring_verifier.update(chunk3)
  let (matched_pk, ring_tc) = stream_ring_verifier.verify_with_keyring(
    ring, release_sig,
  )
  println("  Loaded keyring:   \{ring.length()} maintainers")
  println("  Matched signer:   \{matched_pk.key_id_hex()} (\{ring_tc})")

  // Rotate Bob's secret key passphrase without changing Key ID or public key
  let salt1 = Bytes::makei(32, fn(i) { (0x31 + i).to_byte() })
  let salt2 = Bytes::makei(32, fn(i) { (0x71 + i).to_byte() })
  let bob_box_v1 = bob_sk.to_box_encrypted(
    "old-maintainer-pass",
    salt1,
    opslimit=32768UL,
    memlimit=1048576UL,
  )
  let bob_box_v2 = @minisign.SecretKey::reencrypt(
    bob_box_v1,
    old_password="old-maintainer-pass",
    "rotated-2026-pass",
    salt2,
    opslimit=32768UL,
    memlimit=1048576UL,
  )
  let bob_decrypted = @minisign.SecretKey::from_box(
    bob_box_v2,
    password="rotated-2026-pass",
  )
  println(
    "  Key rotation:     OK (Key ID preserved: \{bob_decrypted.key_id_hex()})",
  )
  println("")

  // -------------------------------------------------------------------------
  // Scenario 3: Zero-Dependency Wasm/JS Single-Line Base64 Public Key Verify
  // -------------------------------------------------------------------------
  println(
    "[Scenario 3] Zero-dependency in-memory Base64 public key verification",
  )
  let embedded_pk_b64 = bob_pk.to_base64()
  let manifest_bytes = b"{\"package\":\"moon_minisign\",\"version\":\"0.2.0\"}"
  let manifest_sig = bob_decrypted.sign(
    manifest_bytes,
    prehashed=true,
    trusted_comment="manifest:v0.2.0",
  )
  let manifest_tc = @minisign.verify_with_base64_pk(
    embedded_pk_b64,
    manifest_sig.to_box(),
    manifest_bytes,
    allow_legacy=false,
  )
  println("  Embedded PK:      \{embedded_pk_b64}")
  println("  Verified comment: \{manifest_tc}")
  println("")
  println("All 3 scenarios verified successfully!")
}

///|
fn main {
  demo_release_workflow() catch {
    _ => abort("release_workflow demo failed")
  }
}
