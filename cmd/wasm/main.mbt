///|
/// Zero-import `wasm-gc` foreign library bridge exposing `ymz-xo/moon_minisign`
/// to browsers and Node.js with zero host imports (`WebAssembly.instantiate(bytes, {})`).
let rand_buf : Array[Byte] = []

///|
let data_buf : Array[Byte] = []

///|
let sb_pk : StringBuilder = StringBuilder()

///|
let sb_sk : StringBuilder = StringBuilder()

///|
let sb_sig : StringBuilder = StringBuilder()

///|
let sb_pw : StringBuilder = StringBuilder()

///|
let sb_pw2 : StringBuilder = StringBuilder()

///|
let sb_tc : StringBuilder = StringBuilder()

///|
let sb_uc : StringBuilder = StringBuilder()

///|
let stream_signer : Ref[@minisign.PrehashSigner] = Ref(
  @minisign.PrehashSigner::new(),
)

///|
let stream_verifier : Ref[@minisign.PrehashVerifier] = Ref(
  @minisign.PrehashVerifier::new(),
)

///|
let stream_chunk : Array[Byte] = []

///|
let out_json : Ref[Bytes] = Ref(b"")

///|
let out_err : Ref[Bytes] = Ref(b"")

///|
fn set_ok(json : String) -> Int32 {
  out_json.val = @utf8.encode(json)
  out_err.val = b""
  0
}

///|
fn set_err(msg : String) -> Int32 {
  out_json.val = b""
  out_err.val = @utf8.encode(msg)
  1
}

///|
fn format_err(err : @minisign.MinisignError) -> String {
  match err {
    @minisign.InvalidPublicKeyFormat(m) => "Invalid public key format: \{m}"
    @minisign.InvalidSecretKeyFormat(m) => "Invalid secret key format: \{m}"
    @minisign.InvalidSignatureFormat(m) => "Invalid signature format: \{m}"
    @minisign.UnsupportedAlgorithm(m) => "Unsupported algorithm: \{m}"
    @minisign.UnsupportedKdf(m) => "Unsupported KDF: \{m}"
    @minisign.UnsupportedChecksum(m) => "Unsupported checksum: \{m}"
    @minisign.InvalidKeyId => "Invalid key ID (must be 8 bytes)"
    @minisign.KeyIdMismatch =>
      "Key ID mismatch: signature does not match this public key or keyring"
    @minisign.InvalidChecksum =>
      "Wrong password or corrupted secret key checksum"
    @minisign.InvalidSignature =>
      "InvalidSignature: payload does not match signature (file was modified or wrong key)"
    @minisign.InvalidTrustedCommentSignature =>
      "InvalidTrustedCommentSignature: trusted comment was tampered with"
    @minisign.LegacySignatureDisallowed =>
      "LegacySignatureDisallowed: legacy non-prehashed (Ed) signatures are disallowed"
    @minisign.MissingPassword =>
      "MissingPassword: secret key is scrypt-encrypted; please enter its passphrase"
    @minisign.CryptoError(m) => "Cryptographic error: \{m}"
  }
}

///|
fn hex_nibble(n : Int32) -> Char {
  let d = n & 0xF
  if d < 10 {
    (48 + d).unsafe_to_char()
  } else {
    (87 + d).unsafe_to_char()
  }
}

///|
fn write_json_string(sb : StringBuilder, s : String) -> Unit {
  sb.write_char('"')
  for ch in s {
    match ch {
      '"' => sb.write_string("\\\"")
      '\\' => sb.write_string("\\\\")
      '\n' => sb.write_string("\\n")
      '\r' => sb.write_string("\\r")
      '\t' => sb.write_string("\\t")
      _ => {
        let code = ch.to_int()
        if code < 0x20 {
          sb.write_string("\\u00")
          sb.write_char(hex_nibble(code >> 4))
          sb.write_char(hex_nibble(code))
        } else {
          sb.write_char(ch)
        }
      }
    }
  }
  sb.write_char('"')
}

///|
fn flush_stream_chunk() -> Unit {
  if stream_chunk.length() > 0 {
    let b = Bytes::from_array(stream_chunk)
    stream_signer.val.update(b)
    stream_verifier.val.update(b)
    stream_chunk.clear()
  }
}

///|
fn parse_single_pk(
  raw : String,
) -> @minisign.PublicKey raise @minisign.MinisignError {
  let trimmed = raw.trim().to_owned()
  if trimmed.contains("\n") || trimmed.has_prefix("untrusted comment: ") {
    @minisign.PublicKey::from_box(trimmed)
  } else {
    @minisign.PublicKey::from_base64(trimmed)
  }
}

///|
#export_name("ms_reset")
pub fn ms_reset() -> Unit {
  rand_buf.clear()
  data_buf.clear()
  sb_pk.reset()
  sb_sk.reset()
  sb_sig.reset()
  sb_pw.reset()
  sb_pw2.reset()
  sb_tc.reset()
  sb_uc.reset()
  stream_chunk.clear()
  stream_signer.val = @minisign.PrehashSigner::new()
  stream_verifier.val = @minisign.PrehashVerifier::new()
  out_json.val = b""
  out_err.val = b""
}

///|
#export_name("ms_stream_reset")
pub fn ms_stream_reset() -> Unit {
  stream_chunk.clear()
  stream_signer.val = @minisign.PrehashSigner::new()
  stream_verifier.val = @minisign.PrehashVerifier::new()
}

///|
#export_name("ms_push_rand_byte")
pub fn ms_push_rand_byte(b : Int32) -> Unit {
  rand_buf.push((b & 0xFF).to_byte())
}

///|
#export_name("ms_push_data_byte")
pub fn ms_push_data_byte(b : Int32) -> Unit {
  data_buf.push((b & 0xFF).to_byte())
}

///|
#export_name("ms_stream_push_byte")
pub fn ms_stream_push_byte(b : Int32) -> Unit {
  stream_chunk.push((b & 0xFF).to_byte())
  if stream_chunk.length() >= 4096 {
    flush_stream_chunk()
  }
}

///|
#export_name("ms_push_str_char")
pub fn ms_push_str_char(slot : Int32, code_point : Int32) -> Unit {
  if code_point.to_char() is Some(ch) {
    match slot {
      0 => sb_pk.write_char(ch)
      1 => sb_sk.write_char(ch)
      2 => sb_sig.write_char(ch)
      3 => sb_pw.write_char(ch)
      4 => sb_pw2.write_char(ch)
      5 => sb_tc.write_char(ch)
      6 => sb_uc.write_char(ch)
      _ => ()
    }
  }
}

///|
/// Generate a Minisign keypair using caller-supplied CSPRNG bytes (`rand_buf`).
/// `mode == 0`: unencrypted (`-W`, needs >= 40 random bytes: seed[32] || key_id[8]).
/// `mode == 1`: fast scrypt (`opslimit=32768, memlimit=1 MiB`, needs >= 72 random bytes).
/// `mode == 2`: full libsodium interactive scrypt (`opslimit=524288, memlimit=16 MiB`, needs >= 72 bytes).
#export_name("ms_generate_keypair")
pub fn ms_generate_keypair(mode : Int32) -> Int32 {
  let needed = if mode == 0 { 40 } else { 72 }
  if rand_buf.length() < needed {
    return set_err(
      "need at least \{needed} CSPRNG bytes from browser Web Crypto",
    )
  }
  let rand_bytes = Bytes::from_array(rand_buf)
  let seed = rand_bytes[0:32].to_owned()
  let key_id = rand_bytes[32:40].to_owned()
  let uc_raw = sb_uc.to_string()
  let untrusted_comment = if uc_raw.length() > 0 {
    uc_raw
  } else {
    "minisign encrypted secret key"
  }
  let sk = @minisign.SecretKey::from_seed(seed, key_id, untrusted_comment~) catch {
    err => return set_err(format_err(err))
  }
  let pk = sk.public_key()
  let sec_box = if mode == 0 {
    sk.to_box_unencrypted()
  } else {
    let pw = sb_pw.to_string()
    let salt = rand_bytes[40:72].to_owned()
    let (ops, mem) = if mode == 2 {
      (@minisign.opslimit_interactive, @minisign.memlimit_interactive)
    } else {
      (32768UL, 1048576UL)
    }
    sk.to_box_encrypted(pw, salt, opslimit=ops, memlimit=mem) catch {
      err => return set_err(format_err(err))
    }
  }
  let sb = StringBuilder()
  sb.write_string("{\"key_id\":")
  write_json_string(sb, pk.key_id_hex())
  sb.write_string(",\"pub_b64\":")
  write_json_string(sb, pk.to_base64())
  sb.write_string(",\"pub_box\":")
  write_json_string(sb, pk.to_box())
  sb.write_string(",\"sec_box\":")
  write_json_string(sb, sec_box)
  sb.write_char('}')
  set_ok(sb.to_string())
}

///|
/// Sign the streamed payload (prehashed `ED`, BLAKE2b-512) using slot 1 `.key` + slot 3 password.
#export_name("ms_sign_stream")
pub fn ms_sign_stream() -> Int32 {
  flush_stream_chunk()
  let sk = @minisign.SecretKey::from_box(
    sb_sk.to_string(),
    password=sb_pw.to_string(),
  ) catch {
    err => return set_err(format_err(err))
  }
  let tc_raw = sb_tc.to_string()
  let trusted_comment = if tc_raw.length() > 0 {
    tc_raw
  } else {
    "timestamp:0\tfile:unknown"
  }
  let uc_raw = sb_uc.to_string()
  let untrusted_comment = if uc_raw.length() > 0 {
    uc_raw
  } else {
    "signature from minisign secret key"
  }
  let sig = stream_signer.val.sign(sk, trusted_comment~, untrusted_comment~) catch {
    err => return set_err(format_err(err))
  }
  let sb = StringBuilder()
  sb.write_string("{\"key_id\":")
  write_json_string(sb, sig.key_id_hex())
  sb.write_string(",\"algorithm\":\"ED (prehashed BLAKE2b-512)\"")
  sb.write_string(",\"trusted_comment\":")
  write_json_string(sb, sig.trusted_comment())
  sb.write_string(",\"untrusted_comment\":")
  write_json_string(sb, sig.untrusted_comment())
  sb.write_string(",\"sig_box\":")
  write_json_string(sb, sig.to_box())
  sb.write_char('}')
  set_ok(sb.to_string())
}

///|
/// Sign buffered bytes (`data_buf`) in either prehashed (`ED`, `prehashed != 0`) or legacy (`Ed`) mode.
#export_name("ms_sign_bytes")
pub fn ms_sign_bytes(prehashed : Int32) -> Int32 {
  let sk = @minisign.SecretKey::from_box(
    sb_sk.to_string(),
    password=sb_pw.to_string(),
  ) catch {
    err => return set_err(format_err(err))
  }
  let tc_raw = sb_tc.to_string()
  let trusted_comment = if tc_raw.length() > 0 {
    tc_raw
  } else {
    "timestamp:0\tfile:unknown"
  }
  let uc_raw = sb_uc.to_string()
  let untrusted_comment = if uc_raw.length() > 0 {
    uc_raw
  } else {
    "signature from minisign secret key"
  }
  let pre = prehashed != 0
  let sig = sk.sign(
    Bytes::from_array(data_buf),
    prehashed=pre,
    trusted_comment~,
    untrusted_comment~,
  ) catch {
    err => return set_err(format_err(err))
  }
  let alg = if pre { "ED (prehashed BLAKE2b-512)" } else { "Ed (legacy)" }
  let sb = StringBuilder()
  sb.write_string("{\"key_id\":")
  write_json_string(sb, sig.key_id_hex())
  sb.write_string(",\"algorithm\":")
  write_json_string(sb, alg)
  sb.write_string(",\"trusted_comment\":")
  write_json_string(sb, sig.trusted_comment())
  sb.write_string(",\"untrusted_comment\":")
  write_json_string(sb, sig.untrusted_comment())
  sb.write_string(",\"sig_box\":")
  write_json_string(sb, sig.to_box())
  sb.write_char('}')
  set_ok(sb.to_string())
}

///|
/// Verify streamed payload against slot 2 `.minisig` and slot 0 `.pub` / Base64 PK / keyring.
#export_name("ms_verify_stream")
pub fn ms_verify_stream(use_keyring : Int32) -> Int32 {
  flush_stream_chunk()
  let sig = @minisign.Signature::from_box(sb_sig.to_string()) catch {
    err => return set_err(format_err(err))
  }
  let (matched_pk, tc) = if use_keyring != 0 {
    let ring = @minisign.PublicKey::from_keyring_text(sb_pk.to_string()) catch {
      err => return set_err(format_err(err))
    }
    stream_verifier.val.verify_with_keyring(ring, sig) catch {
      err => return set_err(format_err(err))
    }
  } else {
    let pk = parse_single_pk(sb_pk.to_string()) catch {
      err => return set_err(format_err(err))
    }
    let verified_tc = stream_verifier.val.verify(pk, sig) catch {
      err => return set_err(format_err(err))
    }
    (pk, verified_tc)
  }
  let sb = StringBuilder()
  sb.write_string("{\"verified\":true,\"key_id\":")
  write_json_string(sb, matched_pk.key_id_hex())
  sb.write_string(",\"algorithm\":\"ED (prehashed BLAKE2b-512)\"")
  sb.write_string(",\"trusted_comment\":")
  write_json_string(sb, tc)
  sb.write_string(",\"untrusted_comment\":")
  write_json_string(sb, sig.untrusted_comment())
  sb.write_string(",\"signer_comment\":")
  write_json_string(sb, matched_pk.untrusted_comment())
  sb.write_char('}')
  set_ok(sb.to_string())
}

///|
/// Verify buffered bytes (`data_buf`) supporting both `ED` prehashed and `Ed` legacy signatures.
#export_name("ms_verify_bytes")
pub fn ms_verify_bytes(allow_legacy : Int32, use_keyring : Int32) -> Int32 {
  let sig = @minisign.Signature::from_box(sb_sig.to_string()) catch {
    err => return set_err(format_err(err))
  }
  let payload = Bytes::from_array(data_buf)
  let allow = allow_legacy != 0
  let (matched_pk, tc) = if use_keyring != 0 {
    let ring = @minisign.PublicKey::from_keyring_text(sb_pk.to_string()) catch {
      err => return set_err(format_err(err))
    }
    @minisign.verify_with_keyring(ring, sig, payload, allow_legacy=allow) catch {
      err => return set_err(format_err(err))
    }
  } else {
    let pk = parse_single_pk(sb_pk.to_string()) catch {
      err => return set_err(format_err(err))
    }
    let verified_tc = pk.verify(payload, sig, allow_legacy=allow) catch {
      err => return set_err(format_err(err))
    }
    (pk, verified_tc)
  }
  let alg = if sig.is_prehashed() {
    "ED (prehashed BLAKE2b-512)"
  } else {
    "Ed (legacy)"
  }
  let sb = StringBuilder()
  sb.write_string("{\"verified\":true,\"key_id\":")
  write_json_string(sb, matched_pk.key_id_hex())
  sb.write_string(",\"algorithm\":")
  write_json_string(sb, alg)
  sb.write_string(",\"trusted_comment\":")
  write_json_string(sb, tc)
  sb.write_string(",\"untrusted_comment\":")
  write_json_string(sb, sig.untrusted_comment())
  sb.write_string(",\"signer_comment\":")
  write_json_string(sb, matched_pk.untrusted_comment())
  sb.write_char('}')
  set_ok(sb.to_string())
}

///|
/// Key management & inspection helper:
/// `action == 0`: inspect `.minisig` (slot 2)
/// `action == 1`: inspect `.pub` or Base64 PK (slot 0)
/// `action == 2`: recreate `.pub` from `.key` (slot 1 + slot 3 password)
/// `action == 3`: re-encrypt / strip `.key` passphrase (slot 1 + slot 3 old pw + slot 4 new pw + rand_buf[0..32] salt, fast scrypt)
/// `action == 4`: re-encrypt `.key` with full libsodium interactive scrypt
#export_name("ms_manage_key_or_inspect")
pub fn ms_manage_key_or_inspect(action : Int32) -> Int32 {
  match action {
    0 => {
      let sig = @minisign.Signature::from_box(sb_sig.to_string()) catch {
        err => return set_err(format_err(err))
      }
      let alg = if sig.is_prehashed() {
        "ED (prehashed BLAKE2b-512)"
      } else {
        "Ed (legacy)"
      }
      let sb = StringBuilder()
      sb.write_string("{\"kind\":\"signature\",\"algorithm\":")
      write_json_string(sb, alg)
      sb.write_string(",\"key_id\":")
      write_json_string(sb, sig.key_id_hex())
      sb.write_string(",\"untrusted_comment\":")
      write_json_string(sb, sig.untrusted_comment())
      sb.write_string(",\"trusted_comment\":")
      write_json_string(sb, sig.trusted_comment())
      sb.write_char('}')
      set_ok(sb.to_string())
    }
    1 => {
      let pk = parse_single_pk(sb_pk.to_string()) catch {
        err => return set_err(format_err(err))
      }
      let sb = StringBuilder()
      sb.write_string("{\"kind\":\"public_key\",\"algorithm\":\"Ed (Ed25519)\"")
      sb.write_string(",\"key_id\":")
      write_json_string(sb, pk.key_id_hex())
      sb.write_string(",\"pub_b64\":")
      write_json_string(sb, pk.to_base64())
      sb.write_string(",\"untrusted_comment\":")
      write_json_string(sb, pk.untrusted_comment())
      sb.write_char('}')
      set_ok(sb.to_string())
    }
    2 => {
      let sk = @minisign.SecretKey::from_box(
        sb_sk.to_string(),
        password=sb_pw.to_string(),
      ) catch {
        err => return set_err(format_err(err))
      }
      let pk = sk.public_key()
      let sb = StringBuilder()
      sb.write_string("{\"key_id\":")
      write_json_string(sb, pk.key_id_hex())
      sb.write_string(",\"pub_b64\":")
      write_json_string(sb, pk.to_base64())
      sb.write_string(",\"pub_box\":")
      write_json_string(sb, pk.to_box())
      sb.write_char('}')
      set_ok(sb.to_string())
    }
    3 | 4 => {
      let new_pw = sb_pw2.to_string()
      let salt = if new_pw.length() > 0 {
        if rand_buf.length() < 32 {
          return set_err("need 32 CSPRNG salt bytes for scrypt re-encryption")
        }
        Bytes::from_array(rand_buf)[0:32].to_owned()
      } else {
        Bytes::make(32, b'\x00')
      }
      let (ops, mem) = if action == 4 {
        (@minisign.opslimit_interactive, @minisign.memlimit_interactive)
      } else {
        (32768UL, 1048576UL)
      }
      let updated = @minisign.SecretKey::reencrypt(
        sb_sk.to_string(),
        old_password=sb_pw.to_string(),
        new_pw,
        salt,
        opslimit=ops,
        memlimit=mem,
      ) catch {
        err => return set_err(format_err(err))
      }
      let sb = StringBuilder()
      sb.write_string("{\"encrypted\":")
      sb.write_string(if new_pw.length() > 0 { "true" } else { "false" })
      sb.write_string(",\"sec_box\":")
      write_json_string(sb, updated)
      sb.write_char('}')
      set_ok(sb.to_string())
    }
    _ => set_err("unknown action code")
  }
}

///|
#export_name("ms_get_out_len")
pub fn ms_get_out_len() -> Int32 {
  out_json.val.length()
}

///|
#export_name("ms_get_out_byte")
pub fn ms_get_out_byte(index : Int32) -> Int32 {
  if index >= 0 && index < out_json.val.length() {
    out_json.val[index].to_int()
  } else {
    0
  }
}

///|
#export_name("ms_get_err_len")
pub fn ms_get_err_len() -> Int32 {
  out_err.val.length()
}

///|
#export_name("ms_get_err_byte")
pub fn ms_get_err_byte(index : Int32) -> Int32 {
  if index >= 0 && index < out_err.val.length() {
    out_err.val[index].to_int()
  } else {
    0
  }
}
