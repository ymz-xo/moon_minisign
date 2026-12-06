///|
/// Streaming prehashed (`ED`, BLAKE2b-512) signer and verifier for large files.
/// Allows feeding data incrementally in arbitrary chunks without loading the
/// entire payload into memory at once.
pub struct PrehashVerifier {
  hasher : @blake2b.Hasher
}

///|
pub fn PrehashVerifier::new() -> PrehashVerifier {
  { hasher: try! @blake2b.Hasher::new(out_len=64), }
}

///|
pub fn PrehashVerifier::update(self : PrehashVerifier, chunk : Bytes) -> Unit {
  self.hasher.update(chunk)
}

///|
/// Finalize the streaming BLAKE2b-512 digest and verify a prehashed (`ED`) signature.
/// Rejects legacy (`Ed`) signatures since streaming mode requires prehashed digests.
pub fn PrehashVerifier::verify(
  self : PrehashVerifier,
  public_key : PublicKey,
  signature : Signature,
) -> String raise MinisignError {
  if !signature.prehashed {
    raise LegacySignatureDisallowed
  }
  let mut is_zero_id = true
  for i in 0..<8 {
    if public_key.key_id[i] != b'\x00' {
      is_zero_id = false
    }
  }
  if !is_zero_id && !constant_time_eq(public_key.key_id, signature.key_id) {
    raise KeyIdMismatch
  }
  let digest = self.hasher.finalize()
  let ok_data = @ed25519.verify(
    public_key.public_key,
    digest,
    signature.signature,
  ) catch {
    _ => raise CryptoError("ed25519 verification error")
  }
  if !ok_data {
    raise InvalidSignature
  }
  let comment_bytes = string_to_utf8_bytes(signature.trusted_comment)
  let global_msg = concat_bytes(signature.signature, comment_bytes)
  let ok_global = @ed25519.verify(
    public_key.public_key,
    global_msg,
    signature.global_signature,
  ) catch {
    _ => raise CryptoError("ed25519 trusted comment verification error")
  }
  if !ok_global {
    raise InvalidTrustedCommentSignature
  }
  signature.trusted_comment
}

///|
/// Finalize the streaming BLAKE2b-512 digest once and verify a prehashed (`ED`)
/// signature against a ring of trusted maintainer public keys.
/// Returns the matching `(PublicKey, trusted_comment)` on success.
pub fn PrehashVerifier::verify_with_keyring(
  self : PrehashVerifier,
  keys : Array[PublicKey],
  signature : Signature,
) -> (PublicKey, String) raise MinisignError {
  if !signature.prehashed {
    raise LegacySignatureDisallowed
  }
  let digest = self.hasher.finalize()
  let comment_bytes = string_to_utf8_bytes(signature.trusted_comment)
  let global_msg = concat_bytes(signature.signature, comment_bytes)
  let mut matched_id = false
  let mut last_err : MinisignError = KeyIdMismatch
  for pk in keys {
    if pk.matches_signature(signature) {
      matched_id = true
      let ok_data = @ed25519.verify(pk.public_key, digest, signature.signature) catch {
        _ => {
          last_err = CryptoError("ed25519 verification error")
          false
        }
      }
      if !ok_data {
        if last_err is KeyIdMismatch {
          last_err = InvalidSignature
        }
        continue
      }
      let ok_global = @ed25519.verify(
        pk.public_key,
        global_msg,
        signature.global_signature,
      ) catch {
        _ => {
          last_err = CryptoError("ed25519 trusted comment verification error")
          false
        }
      }
      if !ok_global {
        last_err = InvalidTrustedCommentSignature
        continue
      }
      return (pk, signature.trusted_comment)
    }
  }
  if !matched_id {
    raise KeyIdMismatch
  }
  raise last_err
}

///|
pub struct PrehashSigner {
  hasher : @blake2b.Hasher
}

///|
pub fn PrehashSigner::new() -> PrehashSigner {
  { hasher: try! @blake2b.Hasher::new(out_len=64), }
}

///|
pub fn PrehashSigner::update(self : PrehashSigner, chunk : Bytes) -> Unit {
  self.hasher.update(chunk)
}

///|
/// Finalize the streaming BLAKE2b-512 digest and emit a prehashed (`ED`) signature.
pub fn PrehashSigner::sign(
  self : PrehashSigner,
  secret_key : SecretKey,
  trusted_comment~ : String = "timestamp:0\tfile:unknown",
  untrusted_comment~ : String = "signature from minisign secret key",
) -> Signature raise MinisignError {
  let digest = self.hasher.finalize()
  let signature = @ed25519.sign(secret_key.seed, digest) catch {
    _ => raise CryptoError("ed25519 signing failed")
  }
  let comment_bytes = string_to_utf8_bytes(trusted_comment)
  let global_msg = concat_bytes(signature, comment_bytes)
  let global_signature = @ed25519.sign(secret_key.seed, global_msg) catch {
    _ => raise CryptoError("ed25519 global signing failed")
  }
  {
    prehashed: true,
    key_id: secret_key.key_id,
    signature,
    untrusted_comment,
    trusted_comment,
    global_signature,
  }
}
