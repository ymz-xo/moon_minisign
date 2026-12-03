///|
/// Minisign Ed25519 public key (`.pub` file or single-line Base64 string).
#derive(Eq, Debug)
pub struct PublicKey {
  key_id : Bytes
  public_key : Bytes
  untrusted_comment : String
}

///|
/// Parse a Minisign public key from its single-line Base64 representation
/// (e.g., `RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3`).
pub fn PublicKey::from_base64(
  s : String,
  untrusted_comment~ : String = "",
) -> PublicKey raise MinisignError {
  let raw = @base64.decode(s) catch {
    _ => raise InvalidPublicKeyFormat("invalid base64 in public key")
  }
  if raw.length() != 42 {
    raise InvalidPublicKeyFormat(
      "expected 42 decoded public key bytes, got \{raw.length()}",
    )
  }
  if raw[0] != b'E' || raw[1] != b'd' {
    raise UnsupportedAlgorithm("public key algorithm must be 'Ed'")
  }
  let key_id = raw[2:10].to_owned()
  let public_key = raw[10:42].to_owned()
  let comment = if untrusted_comment.length() > 0 {
    untrusted_comment
  } else {
    "minisign public key \{format_key_id_hex(key_id)}"
  }
  { key_id, public_key, untrusted_comment: comment, }
}

///|
/// Parse a standard 2-line Minisign `.pub` public key file.
pub fn PublicKey::from_box(content : String) -> PublicKey raise MinisignError {
  let lines = split_lines_trimmed(content)
  if lines.length() != 2 {
    raise InvalidPublicKeyFormat(
      "expected 2 lines in public key box, got \{lines.length()}",
    )
  }
  let comment = match strip_prefix(lines[0], untrusted_comment_prefix) {
    Some(c) => c
    None =>
      raise InvalidPublicKeyFormat(
        "line 1 must start with 'untrusted comment: '",
      )
  }
  PublicKey::from_base64(lines[1], untrusted_comment=comment)
}

///|
/// Encode this public key as a single-line Minisign Base64 string.
pub fn PublicKey::to_base64(self : PublicKey) -> String {
  let raw = FixedArray::make(42, b'\x00')
  raw[0] = b'E'
  raw[1] = b'd'
  for i in 0..<8 {
    raw[2 + i] = self.key_id[i]
  }
  for i in 0..<32 {
    raw[10 + i] = self.public_key[i]
  }
  @base64.encode(Bytes::from_array(raw))
}

///|
/// Serialize this public key to the standard 2-line `.pub` file format.
pub fn PublicKey::to_box(self : PublicKey) -> String {
  "\{untrusted_comment_prefix}\{self.untrusted_comment}\n\{self.to_base64()}\n"
}

///|
pub fn PublicKey::key_id_bytes(self : PublicKey) -> Bytes {
  self.key_id
}

///|
pub fn PublicKey::key_id_hex(self : PublicKey) -> String {
  format_key_id_hex(self.key_id)
}

///|
pub fn PublicKey::raw_bytes(self : PublicKey) -> Bytes {
  self.public_key
}

///|
pub fn PublicKey::untrusted_comment(self : PublicKey) -> String {
  self.untrusted_comment
}

///|
/// Verify a Minisign signature against `data`.
/// Checks key ID match, data signature (prehashed BLAKE2b-512 or legacy raw),
/// and global signature over `(signature || trusted_comment)`.
/// Returns the verified trusted comment on success.
pub fn PublicKey::verify(
  self : PublicKey,
  data : Bytes,
  signature : Signature,
  allow_legacy~ : Bool = true,
) -> String raise MinisignError {
  if !signature.prehashed && !allow_legacy {
    raise LegacySignatureDisallowed
  }
  // Check Key ID unless public key uses all-zero wildcard key ID
  let mut is_zero_id = true
  for i in 0..<8 {
    if self.key_id[i] != b'\x00' {
      is_zero_id = false
    }
  }
  if !is_zero_id && !constant_time_eq(self.key_id, signature.key_id) {
    raise KeyIdMismatch
  }
  let payload = if signature.prehashed { @blake2b.hash_512(data) } else { data }
  let ok_data = @ed25519.verify(self.public_key, payload, signature.signature) catch {
    _ => raise CryptoError("ed25519 verification error")
  }
  if !ok_data {
    raise InvalidSignature
  }
  // Global signature binds primary signature + UTF-8 trusted comment
  let comment_bytes = string_to_utf8_bytes(signature.trusted_comment)
  let global_msg = concat_bytes(signature.signature, comment_bytes)
  let ok_global = @ed25519.verify(
    self.public_key,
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
