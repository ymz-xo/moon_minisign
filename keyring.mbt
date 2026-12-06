///|
/// Key-ring verification and secret key password rotation helpers.

///|
/// Return true if this public key's key ID matches `signature` (or uses the
/// all-zero wildcard key ID).
pub fn PublicKey::matches_signature(
  self : PublicKey,
  signature : Signature,
) -> Bool {
  let mut is_zero = true
  for i in 0..<8 {
    if self.key_id[i] != b'\x00' {
      is_zero = false
    }
  }
  is_zero || constant_time_eq(self.key_id, signature.key_id)
}

///|
/// Verify a signature against a ring of trusted maintainer public keys.
/// Selects candidate keys matching the signature's key ID and returns the
/// matching `(PublicKey, trusted_comment)` on success.
pub fn verify_with_keyring(
  keys : Array[PublicKey],
  signature : Signature,
  data : Bytes,
  allow_legacy~ : Bool = true,
) -> (PublicKey, String) raise MinisignError {
  let mut matched_id = false
  let mut last_err : MinisignError = KeyIdMismatch
  for pk in keys {
    if pk.matches_signature(signature) {
      matched_id = true
      let res = Ok(pk.verify(data, signature, allow_legacy~)) catch {
        e => Err(e)
      }
      match res {
        Ok(tc) => return (pk, tc)
        Err(e) => last_err = e
      }
    }
  }
  if !matched_id {
    raise KeyIdMismatch
  }
  raise last_err
}

///|
fn trim_ascii_ws(s : String) -> String {
  let chars = s.to_array()
  let mut start = 0
  let mut end = chars.length()
  while start < end &&
        (
          chars[start] == ' ' ||
          chars[start] == '\t' ||
          chars[start] == '\r' ||
          chars[start] == '\n'
        ) {
    start += 1
  }
  while end > start &&
        (
          chars[end - 1] == ' ' ||
          chars[end - 1] == '\t' ||
          chars[end - 1] == '\r' ||
          chars[end - 1] == '\n'
        ) {
    end -= 1
  }
  let buf = StringBuilder(capacity=end - start)
  for i in start..<end {
    buf.write_char(chars[i])
  }
  buf.to_string()
}

///|
/// Parse a multi-key Minisign keyring text file containing 2-line `.pub` boxes
/// (`untrusted comment: ...` followed by Base64 public key) and/or standalone
/// single-line Base64 public keys. Blank lines and `#`-prefixed comments are ignored.
pub fn PublicKey::from_keyring_text(
  content : String,
) -> Array[PublicKey] raise MinisignError {
  let raw_lines = split_lines_trimmed(content)
  let lines : Array[String] = []
  for raw in raw_lines {
    let trimmed = trim_ascii_ws(raw)
    if trimmed.length() > 0 && !trimmed.has_prefix("#") {
      lines.push(trimmed)
    }
  }
  let keys : Array[PublicKey] = []
  let mut i = 0
  while i < lines.length() {
    match strip_prefix(lines[i], untrusted_comment_prefix) {
      Some(comment) => {
        if i + 1 >= lines.length() {
          raise InvalidPublicKeyFormat("dangling untrusted comment in keyring")
        }
        let next_line = lines[i + 1]
        if next_line.has_prefix(untrusted_comment_prefix) {
          raise InvalidPublicKeyFormat("dangling untrusted comment in keyring")
        }
        keys.push(PublicKey::from_base64(next_line, untrusted_comment=comment))
        i += 2
      }
      None => {
        keys.push(PublicKey::from_base64(lines[i]))
        i += 1
      }
    }
  }
  if keys.length() == 0 {
    raise InvalidPublicKeyFormat("no public keys found in keyring")
  }
  keys
}

///|
/// Rotate (or add/remove) the scrypt passphrase on a Minisign `.key` box
/// without changing the underlying Ed25519 keypair (equivalent to `minisign -C`).
/// Pass an empty `new_password` to output an unencrypted (`-W`) key box.
pub fn SecretKey::reencrypt(
  old_box : String,
  old_password~ : String = "",
  new_password : String,
  new_salt : Bytes,
  opslimit~ : UInt64 = opslimit_interactive,
  memlimit~ : UInt64 = memlimit_interactive,
) -> String raise MinisignError {
  let sk = SecretKey::from_box(old_box, password=old_password)
  if new_password.length() == 0 {
    sk.to_box_unencrypted()
  } else {
    sk.to_box_encrypted(new_password, new_salt, opslimit~, memlimit~)
  }
}
