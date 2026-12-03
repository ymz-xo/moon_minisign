///|
/// moon_minisign CLI: Minisign-compatible key generation, file signing, and verification.
fn print_usage() -> Unit {
  println("moon_minisign - Pure MoonBit Minisign CLI")
  println("")
  println("Usage:")
  println(
    "  moon run cmd/main -- generate -p <pub_file> -s <sec_file> [-W | --password <pw>] [--sensitive]",
  )
  println(
    "  moon run cmd/main -- sign -m <file> -s <sec_file> [-x <sig_file>] [-t <trusted>] [-c <untrusted>] [-l] [--password <pw>]",
  )
  println(
    "  moon run cmd/main -- verify -m <file> (-p <pub_file> | -P <pub_b64>) [-x <sig_file>] [--no-legacy]",
  )
  println("  moon run cmd/main -- inspect-sig <sig_file>")
  println("  moon run cmd/main -- inspect-pub <pub_file>")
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
fn cmd_generate(args : Array[String]) -> Unit {
  let pub_path = match find_flag_value(args, "-p") {
    Some(p) => p
    None => {
      die("missing required -p <pub_file>")
      return
    }
  }
  let sec_path = match find_flag_value(args, "-s") {
    Some(s) => s
    None => {
      die("missing required -s <sec_file>")
      return
    }
  }
  let unencrypted = has_flag(args, "-W")
  let password = find_flag_value(args, "--password").unwrap_or("")
  if !unencrypted && password.length() == 0 {
    die("provide --password <pw> or pass -W for an unencrypted secret key")
    return
  }
  let sk = @minisign.SecretKey::generate() catch {
    _ => {
      die("failed to generate keypair from OS RNG")
      return
    }
  }
  let pk = sk.public_key()
  let sec_box = if unencrypted {
    sk.to_box_unencrypted()
  } else {
    let salt = @minisign.generate_salt() catch {
      _ => {
        die("failed to generate scrypt salt")
        return
      }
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
      _ => {
        die("failed to encrypt secret key")
        return
      }
    }
  }
  @fs.write_string_to_file(pub_path, pk.to_box()) catch {
    _ => {
      die("failed to write public key to \{pub_path}")
      return
    }
  }
  @fs.write_string_to_file(sec_path, sec_box) catch {
    _ => {
      die("failed to write secret key to \{sec_path}")
      return
    }
  }
  println("Generated Minisign keypair (Key ID: \{pk.key_id_hex()})")
  println("Public key: \{pk.to_base64()}")
  println("Saved public key to: \{pub_path}")
  println("Saved secret key to: \{sec_path}")
}

///|
fn cmd_sign(args : Array[String]) -> Unit {
  let msg_path = match find_flag_value(args, "-m") {
    Some(m) => m
    None => {
      die("missing required -m <file>")
      return
    }
  }
  let sec_path = match find_flag_value(args, "-s") {
    Some(s) => s
    None => {
      die("missing required -s <sec_file>")
      return
    }
  }
  let sig_path = find_flag_value(args, "-x").unwrap_or("\{msg_path}.minisig")
  let password = find_flag_value(args, "--password").unwrap_or("")
  let legacy = has_flag(args, "-l")
  let sec_text = @fs.read_file_to_string(sec_path) catch {
    _ => {
      die("failed to read secret key file: \{sec_path}")
      return
    }
  }
  let sk = @minisign.SecretKey::from_box(sec_text, password~) catch {
    @minisign.MissingPassword => {
      die("secret key is encrypted; supply --password <pw>")
      return
    }
    @minisign.InvalidChecksum => {
      die("wrong password or corrupted secret key")
      return
    }
    _ => {
      die("failed to parse secret key")
      return
    }
  }
  let data = @fs.read_file_to_bytes(msg_path) catch {
    _ => {
      die("failed to read message file: \{msg_path}")
      return
    }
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
    _ => {
      die("signing failed")
      return
    }
  }
  @fs.write_string_to_file(sig_path, sig.to_box()) catch {
    _ => {
      die("failed to write signature file: \{sig_path}")
      return
    }
  }
  println("Signed \{msg_path} -> \{sig_path} (Key ID: \{sig.key_id_hex()})")
}

///|
fn cmd_verify(args : Array[String]) -> Unit {
  let msg_path = match find_flag_value(args, "-m") {
    Some(m) => m
    None => {
      die("missing required -m <file>")
      return
    }
  }
  let sig_path = find_flag_value(args, "-x").unwrap_or("\{msg_path}.minisig")
  let allow_legacy = !has_flag(args, "--no-legacy")
  let pk = match find_flag_value(args, "-P") {
    Some(b64) =>
      @minisign.PublicKey::from_base64(b64) catch {
        _ => {
          die("invalid base64 public key")
          return
        }
      }
    None =>
      match find_flag_value(args, "-p") {
        Some(pub_path) => {
          let pub_text = @fs.read_file_to_string(pub_path) catch {
            _ => {
              die("failed to read public key file: \{pub_path}")
              return
            }
          }
          @minisign.PublicKey::from_box(pub_text) catch {
            _ => {
              die("invalid public key box format")
              return
            }
          }
        }
        None => {
          die("provide either -p <pub_file> or -P <pub_base64>")
          return
        }
      }
  }
  let sig_text = @fs.read_file_to_string(sig_path) catch {
    _ => {
      die("failed to read signature file: \{sig_path}")
      return
    }
  }
  let sig = @minisign.Signature::from_box(sig_text) catch {
    _ => {
      die("invalid signature box format")
      return
    }
  }
  let data = @fs.read_file_to_bytes(msg_path) catch {
    _ => {
      die("failed to read message file: \{msg_path}")
      return
    }
  }
  let tc = pk.verify(data, sig, allow_legacy~) catch {
    @minisign.KeyIdMismatch => {
      die("key ID mismatch (pub=\{pk.key_id_hex()}, sig=\{sig.key_id_hex()})")
      return
    }
    @minisign.InvalidSignature => {
      die("signature verification failed")
      return
    }
    @minisign.InvalidTrustedCommentSignature => {
      die("trusted comment signature verification failed")
      return
    }
    @minisign.LegacySignatureDisallowed => {
      die("legacy non-prehashed signatures are disallowed")
      return
    }
    _ => {
      die("verification error")
      return
    }
  }
  println("Signature and comment signature verified")
  println("Trusted comment: \{tc}")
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
fn cmd_inspect_sig(args : Array[String]) -> Unit {
  if args.length() < 2 {
    die("usage: inspect-sig <sig_file>")
    return
  }
  let text = @fs.read_file_to_string(args[1]) catch {
    _ => {
      die("failed to read \{args[1]}")
      return
    }
  }
  let sig = @minisign.Signature::from_box(text) catch {
    _ => {
      die("invalid signature file")
      return
    }
  }
  let mode = if sig.is_prehashed() {
    "ED (prehashed BLAKE2b-512)"
  } else {
    "Ed (legacy)"
  }
  println("Algorithm:         \{mode}")
  println("Key ID:            \{sig.key_id_hex()}")
  println("Untrusted comment: \{sig.untrusted_comment()}")
  println("Trusted comment:   \{sig.trusted_comment()}")
}

///|
fn cmd_inspect_pub(args : Array[String]) -> Unit {
  if args.length() < 2 {
    die("usage: inspect-pub <pub_file>")
    return
  }
  let text = @fs.read_file_to_string(args[1]) catch {
    _ => {
      die("failed to read \{args[1]}")
      return
    }
  }
  let pk = @minisign.PublicKey::from_box(text) catch {
    _ => {
      die("invalid public key file")
      return
    }
  }
  println("Algorithm:         Ed (Ed25519)")
  println("Key ID:            \{pk.key_id_hex()}")
  println("Public Key (B64):  \{pk.to_base64()}")
  println("Untrusted comment: \{pk.untrusted_comment()}")
}

///|
fn main {
  let args = normalize_args(@env.args())
  if args.length() < 1 {
    print_usage()
    return
  }
  match args[0] {
    "generate" => cmd_generate(args)
    "sign" => cmd_sign(args)
    "verify" => cmd_verify(args)
    "inspect-sig" => cmd_inspect_sig(args)
    "inspect-pub" => cmd_inspect_pub(args)
    "-h" | "--help" | "help" => print_usage()
    other => die("unknown command '\{other}'. Run with --help for usage.")
  }
}
