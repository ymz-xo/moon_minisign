///|
/// libsodium interactive scrypt opslimit (524,288).
pub let opslimit_interactive : UInt64 = 524288UL

///|
/// libsodium interactive scrypt memlimit (16 MiB).
pub let memlimit_interactive : UInt64 = 16777216UL

///|
/// libsodium sensitive scrypt opslimit (33,554,432 — official minisign default).
pub let opslimit_sensitive : UInt64 = 33554432UL

///|
/// libsodium sensitive scrypt memlimit (1 GiB — official minisign default).
pub let memlimit_sensitive : UInt64 = 1073741824UL

///|
/// Minisign Ed25519 secret key (decrypted in memory).
#derive(Eq, Debug)
pub struct SecretKey {
  key_id : Bytes
  seed : Bytes
  public_key : Bytes
  untrusted_comment : String
}

///|
fn load_le64_bytes(b : Bytes, off : Int32) -> UInt64 {
  b[off].to_uint64() |
  (b[off + 1].to_uint64() << 8) |
  (b[off + 2].to_uint64() << 16) |
  (b[off + 3].to_uint64() << 24) |
  (b[off + 4].to_uint64() << 32) |
  (b[off + 5].to_uint64() << 40) |
  (b[off + 6].to_uint64() << 48) |
  (b[off + 7].to_uint64() << 56)
}

///|
fn store_le64_arr(arr : FixedArray[Byte], off : Int32, v : UInt64) -> Unit {
  for i in 0..<8 {
    arr[off + i] = ((v >> (i * 8)) & 0xFFUL).to_byte()
  }
}

///|
fn compute_sk_checksum(
  key_id : Bytes,
  seed : Bytes,
  public_key : Bytes,
) -> Bytes {
  // BLAKE2b-256("Ed" || key_id[8] || seed[32] || public_key[32])
  let buf = FixedArray::make(74, b'\x00')
  buf[0] = b'E'
  buf[1] = b'd'
  for i in 0..<8 {
    buf[2 + i] = key_id[i]
  }
  for i in 0..<32 {
    buf[10 + i] = seed[i]
    buf[42 + i] = public_key[i]
  }
  @blake2b.hash_256(Bytes::from_array(buf))
}

///|
/// Construct a Minisign SecretKey deterministically from a 32-byte Ed25519 seed
/// and an 8-byte key identifier.
pub fn SecretKey::from_seed(
  seed : Bytes,
  key_id : Bytes,
  untrusted_comment~ : String = "minisign encrypted secret key",
) -> SecretKey raise MinisignError {
  if key_id.length() != 8 {
    raise InvalidKeyId
  }
  let public_key = @ed25519.public_key_from_seed(seed) catch {
    _ => raise CryptoError("invalid ed25519 seed")
  }
  { key_id, seed, public_key, untrusted_comment, }
}

///|
/// Generate a cryptographically random Minisign keypair using OS randomness (`@env.rand`).
pub fn SecretKey::generate(
  untrusted_comment~ : String = "minisign encrypted secret key",
) -> SecretKey raise MinisignError {
  let seed = match @env.rand(32) {
    Some(b) => b
    None => raise CryptoError("OS random generator unavailable")
  }
  let key_id = match @env.rand(8) {
    Some(b) => b
    None => raise CryptoError("OS random generator unavailable")
  }
  SecretKey::from_seed(seed, key_id, untrusted_comment~)
}

///|
/// Generate a 32-byte cryptographically random salt for scrypt key encryption.
pub fn generate_salt() -> Bytes raise MinisignError {
  match @env.rand(32) {
    Some(b) => b
    None => raise CryptoError("OS random generator unavailable")
  }
}

///|
/// Extract the corresponding Minisign `PublicKey`.
pub fn SecretKey::public_key(self : SecretKey) -> PublicKey {
  {
    key_id: self.key_id,
    public_key: self.public_key,
    untrusted_comment: "minisign public key \{format_key_id_hex(self.key_id)}",
  }
}

///|
pub fn SecretKey::key_id_bytes(self : SecretKey) -> Bytes {
  self.key_id
}

///|
pub fn SecretKey::key_id_hex(self : SecretKey) -> String {
  format_key_id_hex(self.key_id)
}

///|
/// Parse a Minisign `.key` secret key box (both password-encrypted `Sc` and
/// unencrypted `\x00\x00` formats), verifying its BLAKE2b-256 checksum.
pub fn SecretKey::from_box(
  content : String,
  password~ : String = "",
) -> SecretKey raise MinisignError {
  let lines = split_lines_trimmed(content)
  if lines.length() != 2 {
    raise InvalidSecretKeyFormat(
      "expected 2 lines in secret key box, got \{lines.length()}",
    )
  }
  let comment = match strip_prefix(lines[0], untrusted_comment_prefix) {
    Some(c) => c
    None =>
      raise InvalidSecretKeyFormat(
        "line 1 must start with 'untrusted comment: '",
      )
  }
  let raw = @base64.decode(lines[1]) catch {
    _ => raise InvalidSecretKeyFormat("invalid base64 in secret key")
  }
  if raw.length() != 158 {
    raise InvalidSecretKeyFormat(
      "expected 158 decoded secret key bytes, got \{raw.length()}",
    )
  }
  if raw[0] != b'E' || raw[1] != b'd' {
    raise UnsupportedAlgorithm("secret key algorithm must be 'Ed'")
  }
  let is_encrypted = if raw[2] == b'S' && raw[3] == b'c' {
    true
  } else if raw[2] == b'\x00' && raw[3] == b'\x00' {
    false
  } else {
    raise UnsupportedKdf("unsupported secret key KDF algorithm")
  }
  if raw[4] != b'B' || raw[5] != b'2' {
    raise UnsupportedChecksum("checksum algorithm must be 'B2'")
  }
  let salt = raw[6:38].to_owned()
  let opslimit = load_le64_bytes(raw, 38)
  let memlimit = load_le64_bytes(raw, 46)
  let keynum_sk = raw[54:158].to_owned().to_fixedarray()
  if is_encrypted {
    if password.length() == 0 {
      raise MissingPassword
    }
    let pw_bytes = string_to_utf8_bytes(password)
    let stream = @scrypt.scrypt_libsodium(
      pw_bytes, salt, opslimit, memlimit, 104,
    ) catch {
      _ => raise CryptoError("scrypt key derivation failed")
    }
    for i in 0..<104 {
      keynum_sk[i] = (keynum_sk[i].to_int() ^ stream[i].to_int()).to_byte()
    }
  }
  let plain = Bytes::from_array(keynum_sk)
  let key_id = plain[0:8].to_owned()
  let seed = plain[8:40].to_owned()
  let public_key = plain[40:72].to_owned()
  let stored_cksum = plain[72:104].to_owned()
  let mut is_zero_cksum = true
  for i in 0..<32 {
    if stored_cksum[i] != b'\x00' {
      is_zero_cksum = false
    }
  }
  if is_encrypted || !is_zero_cksum {
    let expected_cksum = compute_sk_checksum(key_id, seed, public_key)
    if !constant_time_eq(stored_cksum, expected_cksum) {
      raise InvalidChecksum
    }
  }
  // Also verify derived public key matches embedded public key
  let derived_pk = @ed25519.public_key_from_seed(seed) catch {
    _ => raise CryptoError("invalid ed25519 seed")
  }
  if !constant_time_eq(derived_pk, public_key) {
    raise InvalidSecretKeyFormat("embedded public key does not match seed")
  }
  { key_id, seed, public_key, untrusted_comment: comment, }
}

///|
fn SecretKey::build_keynum_sk_plain(self : SecretKey) -> FixedArray[Byte] {
  let plain = FixedArray::make(104, b'\x00')
  let cksum = compute_sk_checksum(self.key_id, self.seed, self.public_key)
  for i in 0..<8 {
    plain[i] = self.key_id[i]
  }
  for i in 0..<32 {
    plain[8 + i] = self.seed[i]
    plain[40 + i] = self.public_key[i]
    plain[72 + i] = cksum[i]
  }
  plain
}

///|
/// Serialize this secret key in Minisign unencrypted (`-W`) `.key` box format,
/// matching official `minisign 0.12` (zeroed KDF fields and zeroed checksum slot).
pub fn SecretKey::to_box_unencrypted(self : SecretKey) -> String {
  let raw = FixedArray::make(158, b'\x00')
  raw[0] = b'E'
  raw[1] = b'd'
  raw[2] = b'\x00'
  raw[3] = b'\x00'
  raw[4] = b'B'
  raw[5] = b'2'
  for i in 0..<8 {
    raw[54 + i] = self.key_id[i]
  }
  for i in 0..<32 {
    raw[62 + i] = self.seed[i]
    raw[94 + i] = self.public_key[i]
  }
  let b64 = @base64.encode(Bytes::from_array(raw))
  "\{untrusted_comment_prefix}\{self.untrusted_comment}\n\{b64}\n"
}

///|
/// Serialize this secret key in Minisign scrypt-encrypted (`Sc` + `B2`) `.key` box format.
/// Requires a 32-byte random `salt` and a non-empty `password`.
pub fn SecretKey::to_box_encrypted(
  self : SecretKey,
  password : String,
  salt : Bytes,
  opslimit~ : UInt64 = opslimit_interactive,
  memlimit~ : UInt64 = memlimit_interactive,
) -> String raise MinisignError {
  if password.length() == 0 {
    raise MissingPassword
  }
  if salt.length() != 32 {
    raise InvalidSecretKeyFormat("scrypt salt must be exactly 32 bytes")
  }
  let pw_bytes = string_to_utf8_bytes(password)
  let stream = @scrypt.scrypt_libsodium(pw_bytes, salt, opslimit, memlimit, 104) catch {
    _ => raise CryptoError("scrypt key derivation failed")
  }
  let raw = FixedArray::make(158, b'\x00')
  raw[0] = b'E'
  raw[1] = b'd'
  raw[2] = b'S'
  raw[3] = b'c'
  raw[4] = b'B'
  raw[5] = b'2'
  for i in 0..<32 {
    raw[6 + i] = salt[i]
  }
  store_le64_arr(raw, 38, opslimit)
  store_le64_arr(raw, 46, memlimit)
  let plain = self.build_keynum_sk_plain()
  for i in 0..<104 {
    raw[54 + i] = (plain[i].to_int() ^ stream[i].to_int()).to_byte()
  }
  let b64 = @base64.encode(Bytes::from_array(raw))
  "\{untrusted_comment_prefix}\{self.untrusted_comment}\n\{b64}\n"
}

///|
/// Sign `data` with this secret key.
/// Defaults to prehashed mode (`ED`, BLAKE2b-512), matching modern `minisign`.
pub fn SecretKey::sign(
  self : SecretKey,
  data : Bytes,
  prehashed~ : Bool = true,
  trusted_comment~ : String = "timestamp:0\tfile:unknown",
  untrusted_comment~ : String = "signature from minisign secret key",
) -> Signature raise MinisignError {
  let payload = if prehashed { @blake2b.hash_512(data) } else { data }
  let signature = @ed25519.sign(self.seed, payload) catch {
    _ => raise CryptoError("ed25519 signing failed")
  }
  let comment_bytes = string_to_utf8_bytes(trusted_comment)
  let global_msg = concat_bytes(signature, comment_bytes)
  let global_signature = @ed25519.sign(self.seed, global_msg) catch {
    _ => raise CryptoError("ed25519 global signing failed")
  }
  {
    prehashed,
    key_id: self.key_id,
    signature,
    untrusted_comment,
    trusted_comment,
    global_signature,
  }
}
