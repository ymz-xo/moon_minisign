///|
/// moon_minisign CLI: Minisign-compatible key generation, file signing,
/// verification, keyring lookup, public key recovery, and passphrase rotation.
fn usage_text() -> String {
  let lines = [
    "moon_minisign 0.2.0 - Pure MoonBit Minisign CLI (compatible with minisign 0.12)",
    "", "Subcommand Usage:", "  generate        -p <pub> -s <sec> [-W | --password <pw>] [--sensitive] [-q]",
    "  sign            -m <file> -s <sec> [-x <sig>] [-t <trusted>] [-c <untrusted>] [-H | -l] [--password <pw>] [-q]",
    "  verify          -m <file> (-p <pub> | -P <b64> | --keyring <file>) [-x <sig>] [-H | --no-legacy] [-Q] [-q]",
    "  recreate-pub    -s <sec> [-p <pub>] [--password <pw>] [-q]", "  change-password -s <sec> [-o <out_sec>] [--password <old>] (--new-password <new> | -W) [--sensitive] [-q]",
    "  inspect-sig     <sig_file>", "  inspect-pub     <pub_file>", "", "Official minisign Short-Flag Mode:",
    "  -G  Generate keypair (defaults: -p minisign.pub -s minisign.key)", "  -S  Sign file        (-m <file> -s <sec> [-x <sig>] [-H | -l])",
    "  -V  Verify signature (-m <file> (-p <pub> | -P <b64> | --keyring <file>) [-H] [-Q] [-q])",
    "  -R  Recreate .pub    (-s <sec> [-p <pub>])", "  -C  Change password  (-s <sec> [-o <out>] [--password <old>] (--new-password <new> | -W))",
    "  -v, --version        Print version information", "  -h, --help           Print this help message",
  ]
  let buf = StringBuilder()
  for i in 0..<lines.length() {
    if i > 0 {
      buf.write_char('\n')
    }
    buf.write_string(lines[i])
  }
  buf.to_string()
}

///|
fn version_text() -> String {
  "moon_minisign 0.2.0 (compatible with minisign 0.12)"
}

///|
fn die(msg : String) -> Unit {
  println("Error: \{msg}")
  @env.exit(1)
}

///|
fn find_flag_value(args : Array[String], flag : String) -> String? {
  let n = args.length()
  for i in 0..<n {
    if args[i] == flag && i + 1 < n {
      return Some(args[i + 1])
    }
  }
  None
}

///|
fn has_flag(args : Array[String], flag : String) -> Bool {
  for a in args {
    if a == flag {
      return true
    }
  }
  false
}

///|
fn cmd_generate(
  args : Array[String],
  allow_defaults : Bool,
) -> Result[String, String] {
  let pub_path = match find_flag_value(args, "-p") {
    Some(p) => p
    None =>
      if allow_defaults {
        "minisign.pub"
      } else {
        return Err("missing required -p <pub_file>")
      }
  }
  let sec_path = match find_flag_value(args, "-s") {
    Some(s) => s
    None =>
      if allow_defaults {
        "minisign.key"
      } else {
        return Err("missing required -s <sec_file>")
      }
  }
  let unencrypted = has_flag(args, "-W")
  let quiet = has_flag(args, "-q")
  let password = find_flag_value(args, "--password").unwrap_or("")
  if !unencrypted && password.length() == 0 {
    return Err(
      "provide --password <pw> or pass -W for an unencrypted secret key",
    )
  }
  let sk = @minisign.SecretKey::generate() catch {
    _ => return Err("failed to generate keypair from OS RNG")
  }
  let pk = sk.public_key()
  let sec_box = if unencrypted {
    sk.to_box_unencrypted()
  } else {
    let salt = @minisign.generate_salt() catch {
      _ => return Err("failed to generate scrypt salt")
    }
    let sensitive = has_flag(args, "--sensitive")
    let ops = if sensitive {
      @minisign.opslimit_sensitive
    } else {
      @minisign.opslimit_interactive
    }
    let mem = if sensitive {
      @minisign.memlimit_sensitive
    } else {
      @minisign.memlimit_interactive
    }
    sk.to_box_encrypted(password, salt, opslimit=ops, memlimit=mem) catch {
      _ => return Err("failed to encrypt secret key")
    }
  }
  @fs.write_string_to_file(pub_path, pk.to_box()) catch {
    _ => return Err("failed to write public key to \{pub_path}")
  }
  @fs.write_string_to_file(sec_path, sec_box) catch {
    _ => return Err("failed to write secret key to \{sec_path}")
  }
  if quiet {
    return Ok("")
  }
  Ok(
    "Generated Minisign keypair (Key ID: \{pk.key_id_hex()})\n" +
    "Public key: \{pk.to_base64()}\n" +
    "Saved public key to: \{pub_path}\n" +
    "Saved secret key to: \{sec_path}",
  )
}

///|
fn cmd_sign(
  args : Array[String],
  allow_defaults : Bool,
) -> Result[String, String] {
  let msg_path = match find_flag_value(args, "-m") {
    Some(m) => m
    None => return Err("missing required -m <file>")
  }
  let sec_path = match find_flag_value(args, "-s") {
    Some(s) => s
    None =>
      if allow_defaults {
        "minisign.key"
      } else {
        return Err("missing required -s <sec_file>")
      }
  }
  let sig_path = find_flag_value(args, "-x").unwrap_or("\{msg_path}.minisig")
  let password = find_flag_value(args, "--password").unwrap_or("")
  let legacy = has_flag(args, "-l") && !has_flag(args, "-H")
  let quiet = has_flag(args, "-q")
  let sec_text = @fs.read_file_to_string(sec_path) catch {
    _ => return Err("failed to read secret key file: \{sec_path}")
  }
  let sk = @minisign.SecretKey::from_box(sec_text, password~) catch {
    @minisign.MissingPassword =>
      return Err("secret key is encrypted; supply --password <pw>")
    @minisign.InvalidChecksum =>
      return Err("wrong password or corrupted secret key")
    _ => return Err("failed to parse secret key")
  }
  let data = @fs.read_file_to_bytes(msg_path) catch {
    _ => return Err("failed to read message file: \{msg_path}")
  }
  let ts = @env.now() / 1000UL
  let tc = find_flag_value(args, "-t").unwrap_or(
    "timestamp:\{ts}\tfile:\{msg_path}",
  )
  let uc = find_flag_value(args, "-c").unwrap_or(
    "signature from minisign secret key",
  )
  let sig = sk.sign(
    data,
    prehashed=!legacy,
    trusted_comment=tc,
    untrusted_comment=uc,
  ) catch {
    _ => return Err("signing failed")
  }
  @fs.write_string_to_file(sig_path, sig.to_box()) catch {
    _ => return Err("failed to write signature file: \{sig_path}")
  }
  if quiet {
    return Ok("")
  }
  Ok("Signed \{msg_path} -> \{sig_path} (Key ID: \{sig.key_id_hex()})")
}

///|
fn cmd_verify(args : Array[String]) -> Result[String, String] {
  let msg_path = match find_flag_value(args, "-m") {
    Some(m) => m
    None => return Err("missing required -m <file>")
  }
  let sig_path = find_flag_value(args, "-x").unwrap_or("\{msg_path}.minisig")
  let allow_legacy = !has_flag(args, "--no-legacy") && !has_flag(args, "-H")
  let pretty_quiet = has_flag(args, "-Q")
  let quiet = has_flag(args, "-q")
  let sig_text = @fs.read_file_to_string(sig_path) catch {
    _ => return Err("failed to read signature file: \{sig_path}")
  }
  let sig = @minisign.Signature::from_box(sig_text) catch {
    _ => return Err("invalid signature box format")
  }
  let data = @fs.read_file_to_bytes(msg_path) catch {
    _ => return Err("failed to read message file: \{msg_path}")
  }
  match find_flag_value(args, "--keyring") {
    Some(keyring_path) => {
      let keyring_text = @fs.read_file_to_string(keyring_path) catch {
        _ => return Err("failed to read keyring file: \{keyring_path}")
      }
      let keys = @minisign.PublicKey::from_keyring_text(keyring_text) catch {
        _ => return Err("invalid keyring file format: \{keyring_path}")
      }
      let (matched_pk, tc) = @minisign.verify_with_keyring(
        keys,
        sig,
        data,
        allow_legacy~,
      ) catch {
        @minisign.KeyIdMismatch =>
          return Err(
            "no matching public key in keyring for \{sig.key_id_hex()}",
          )
        @minisign.InvalidSignature =>
          return Err("signature verification failed")
        @minisign.InvalidTrustedCommentSignature =>
          return Err("trusted comment signature verification failed")
        @minisign.LegacySignatureDisallowed =>
          return Err("legacy non-prehashed signatures are disallowed")
        _ => return Err("verification error")
      }
      if quiet {
        return Ok("")
      }
      if pretty_quiet {
        return Ok(tc)
      }
      return Ok(
        "Signature and comment signature verified (Key ID: \{matched_pk.key_id_hex()})\n" +
        "Trusted comment: \{tc}",
      )
    }
    None => ()
  }
  let pk = match find_flag_value(args, "-P") {
    Some(b64) =>
      @minisign.PublicKey::from_base64(b64) catch {
        _ => return Err("invalid base64 public key")
      }
    None =>
      match find_flag_value(args, "-p") {
        Some(pub_path) => {
          let pub_text = @fs.read_file_to_string(pub_path) catch {
            _ => return Err("failed to read public key file: \{pub_path}")
          }
          @minisign.PublicKey::from_box(pub_text) catch {
            _ => return Err("invalid public key box format")
          }
        }
        None =>
          return Err(
            "provide -p <pub_file>, -P <pub_base64>, or --keyring <file>",
          )
      }
  }
  let tc = pk.verify(data, sig, allow_legacy~) catch {
    @minisign.KeyIdMismatch =>
      return Err(
        "key ID mismatch (pub=\{pk.key_id_hex()}, sig=\{sig.key_id_hex()})",
      )
    @minisign.InvalidSignature => return Err("signature verification failed")
    @minisign.InvalidTrustedCommentSignature =>
      return Err("trusted comment signature verification failed")
    @minisign.LegacySignatureDisallowed =>
      return Err("legacy non-prehashed signatures are disallowed")
    _ => return Err("verification error")
  }
  if quiet {
    return Ok("")
  }
  if pretty_quiet {
    return Ok(tc)
  }
  Ok("Signature and comment signature verified\nTrusted comment: \{tc}")
}

///|
fn cmd_recreate_pub(
  args : Array[String],
  allow_defaults : Bool,
) -> Result[String, String] {
  let sec_path = match find_flag_value(args, "-s") {
    Some(s) => s
    None =>
      if allow_defaults {
        "minisign.key"
      } else {
        return Err("missing required -s <sec_file>")
      }
  }
  let pub_path = find_flag_value(args, "-p").unwrap_or("minisign.pub")
  let password = find_flag_value(args, "--password").unwrap_or("")
  let quiet = has_flag(args, "-q")
  let sec_text = @fs.read_file_to_string(sec_path) catch {
    _ => return Err("failed to read secret key file: \{sec_path}")
  }
  let sk = @minisign.SecretKey::from_box(sec_text, password~) catch {
    @minisign.MissingPassword =>
      return Err("secret key is encrypted; supply --password <pw>")
    @minisign.InvalidChecksum =>
      return Err("wrong password or corrupted secret key")
    _ => return Err("failed to parse secret key")
  }
  let pk = sk.public_key()
  @fs.write_string_to_file(pub_path, pk.to_box()) catch {
    _ => return Err("failed to write public key to \{pub_path}")
  }
  if quiet {
    return Ok("")
  }
  Ok(
    "Recreated public key (Key ID: \{pk.key_id_hex()})\n" +
    "Public key: \{pk.to_base64()}\n" +
    "Saved public key to: \{pub_path}",
  )
}

///|
fn cmd_change_password(
  args : Array[String],
  allow_defaults : Bool,
) -> Result[String, String] {
  let sec_path = match find_flag_value(args, "-s") {
    Some(s) => s
    None =>
      if allow_defaults {
        "minisign.key"
      } else {
        return Err("missing required -s <sec_file>")
      }
  }
  let out_path = find_flag_value(args, "-o").unwrap_or(sec_path)
  let old_password = find_flag_value(args, "--password").unwrap_or("")
  let unencrypted = has_flag(args, "-W")
  let new_password = if unencrypted {
    ""
  } else {
    find_flag_value(args, "--new-password").unwrap_or("")
  }
  if !unencrypted && new_password.length() == 0 {
    return Err(
      "provide --new-password <pw> or pass -W to remove secret key encryption",
    )
  }
  let quiet = has_flag(args, "-q")
  let sec_text = @fs.read_file_to_string(sec_path) catch {
    _ => return Err("failed to read secret key file: \{sec_path}")
  }
  let salt = @minisign.generate_salt() catch {
    _ => return Err("failed to generate scrypt salt")
  }
  let sensitive = has_flag(args, "--sensitive")
  let opslimit = if sensitive {
    @minisign.opslimit_sensitive
  } else {
    @minisign.opslimit_interactive
  }
  let memlimit = if sensitive {
    @minisign.memlimit_sensitive
  } else {
    @minisign.memlimit_interactive
  }
  let updated_box = @minisign.SecretKey::reencrypt(
    sec_text,
    old_password~,
    new_password,
    salt,
    opslimit~,
    memlimit~,
  ) catch {
    @minisign.MissingPassword =>
      return Err("secret key is encrypted; supply --password <old_pw>")
    @minisign.InvalidChecksum =>
      return Err("wrong current password or corrupted secret key")
    _ => return Err("failed to re-encrypt secret key")
  }
  @fs.write_string_to_file(out_path, updated_box) catch {
    _ => return Err("failed to write updated secret key to \{out_path}")
  }
  if quiet {
    return Ok("")
  }
  if unencrypted {
    Ok("Removed password protection and saved unencrypted key to: \{out_path}")
  } else {
    Ok("Updated secret key password and saved encrypted key to: \{out_path}")
  }
}

///|
fn cmd_inspect_sig(args : Array[String]) -> Result[String, String] {
  if args.length() < 2 {
    return Err("usage: inspect-sig <sig_file>")
  }
  let text = @fs.read_file_to_string(args[1]) catch {
    _ => return Err("failed to read \{args[1]}")
  }
  let sig = @minisign.Signature::from_box(text) catch {
    _ => return Err("invalid signature file")
  }
  let mode = if sig.is_prehashed() {
    "ED (prehashed BLAKE2b-512)"
  } else {
    "Ed (legacy)"
  }
  Ok(
    "Algorithm:         \{mode}\n" +
    "Key ID:            \{sig.key_id_hex()}\n" +
    "Untrusted comment: \{sig.untrusted_comment()}\n" +
    "Trusted comment:   \{sig.trusted_comment()}",
  )
}

///|
fn cmd_inspect_pub(args : Array[String]) -> Result[String, String] {
  if args.length() < 2 {
    return Err("usage: inspect-pub <pub_file>")
  }
  let text = @fs.read_file_to_string(args[1]) catch {
    _ => return Err("failed to read \{args[1]}")
  }
  let pk = @minisign.PublicKey::from_box(text) catch {
    _ => return Err("invalid public key file")
  }
  Ok(
    "Algorithm:         Ed (Ed25519)\n" +
    "Key ID:            \{pk.key_id_hex()}\n" +
    "Public Key (B64):  \{pk.to_base64()}\n" +
    "Untrusted comment: \{pk.untrusted_comment()}",
  )
}

///|
fn run_cli(args : Array[String]) -> Result[String, String] {
  if args.length() < 1 {
    return Ok(usage_text())
  }
  match args[0] {
    "generate" => cmd_generate(args, false)
    "sign" => cmd_sign(args, false)
    "verify" => cmd_verify(args)
    "recreate-pub" => cmd_recreate_pub(args, false)
    "change-password" => cmd_change_password(args, false)
    "inspect-sig" => cmd_inspect_sig(args)
    "inspect-pub" => cmd_inspect_pub(args)
    "-h" | "--help" | "help" => Ok(usage_text())
    "-v" | "--version" | "version" => Ok(version_text())
    _ =>
      // Official minisign short-flag dispatch (-G, -S, -V, -R, -C)
      if has_flag(args, "-G") {
        cmd_generate(args, true)
      } else if has_flag(args, "-S") {
        cmd_sign(args, true)
      } else if has_flag(args, "-V") {
        cmd_verify(args)
      } else if has_flag(args, "-R") {
        cmd_recreate_pub(args, true)
      } else if has_flag(args, "-C") {
        cmd_change_password(args, true)
      } else {
        Err("unknown command '\{args[0]}'. Run with --help for usage.")
      }
  }
}

///|
fn normalize_args(raw : Array[String]) -> Array[String] {
  // On JS target (Node.js), raw is [node, script.js, subcmd, ...];
  // on native/wasm targets, raw is [prog, subcmd, ...].
  let start = if raw.length() >= 2 &&
    (raw[1].has_suffix(".js") || raw[1].has_suffix(".mjs")) {
    2
  } else if raw.length() >= 1 {
    1
  } else {
    0
  }
  let out : Array[String] = []
  for i in start..<raw.length() {
    out.push(raw[i])
  }
  out
}

///|
fn main {
  let args = normalize_args(@env.args())
  match run_cli(args) {
    Ok(out) => if out.length() > 0 { println(out) }
    Err(msg) => die(msg)
  }
}
