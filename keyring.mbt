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
