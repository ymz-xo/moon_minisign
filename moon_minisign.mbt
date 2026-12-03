///|
/// High-level convenience helpers for Minisign verification and signing.

///|
/// Verify a `.minisig` signature box against `data` using a single-line Base64 public key.
/// Returns the verified trusted comment on success.
pub fn verify_with_base64_pk(
  public_key_b64 : String,
  signature_box : String,
  data : Bytes,
  allow_legacy~ : Bool = true,
) -> String raise MinisignError {
  let pk = PublicKey::from_base64(public_key_b64)
  let sig = Signature::from_box(signature_box)
  pk.verify(data, sig, allow_legacy~)
}

///|
/// Verify a `.minisig` signature box against `data` using a 2-line `.pub` public key box.
/// Returns the verified trusted comment on success.
pub fn verify_with_pk_box(
  public_key_box : String,
  signature_box : String,
  data : Bytes,
  allow_legacy~ : Bool = true,
) -> String raise MinisignError {
  let pk = PublicKey::from_box(public_key_box)
  let sig = Signature::from_box(signature_box)
  pk.verify(data, sig, allow_legacy~)
}

///|
/// Compute the 64-byte BLAKE2b-512 prehash digest of `data` (used by `ED` prehashed signatures).
pub fn blake2b_512(data : Bytes) -> Bytes {
  @blake2b.hash_512(data)
}

///|
/// Compute the 32-byte BLAKE2b-256 checksum digest of `data`.
pub fn blake2b_256(data : Bytes) -> Bytes {
  @blake2b.hash_256(data)
}
