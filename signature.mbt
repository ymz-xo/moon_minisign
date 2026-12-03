///|
/// Minisign `.minisig` signature representation supporting both legacy (`Ed`)
/// and prehashed (`ED`, BLAKE2b-512) signatures with trusted comment protection.
#derive(Eq, Debug)
pub struct Signature {
  prehashed : Bool
  key_id : Bytes
  signature : Bytes
  untrusted_comment : String
  trusted_comment : String
  global_signature : Bytes
}

///|
let untrusted_comment_prefix : String = "untrusted comment: "

///|
let trusted_comment_prefix : String = "trusted comment: "

///|
fn split_lines_trimmed(content : String) -> Array[String] {
  let lines : Array[String] = []
  let buf = StringBuilder()
  let chars = content.to_array()
  let n = chars.length()
  let mut i = 0
  while i < n {
    let c = chars[i]
    if c == '\r' {
      if i + 1 < n && chars[i + 1] == '\n' {
        i += 1
      }
      lines.push(buf.to_string())
      buf.reset()
    } else if c == '\n' {
      lines.push(buf.to_string())
      buf.reset()
    } else {
      buf.write_char(c)
    }
    i += 1
  }
  let rem = buf.to_string()
  if rem.length() > 0 {
    lines.push(rem)
  }
  // Drop trailing empty lines
  while lines.length() > 0 && lines[lines.length() - 1].length() == 0 {
    let _ = lines.pop()
  }
  lines
}

///|
fn strip_prefix(s : String, prefix : String) -> String? {
  if s.has_prefix(prefix) {
    let chars = s.to_array()
    let plen = prefix.to_array().length()
    let buf = StringBuilder(capacity=chars.length() - plen)
    for i in plen..<chars.length() {
      buf.write_char(chars[i])
    }
    Some(buf.to_string())
  } else {
    None
  }
}

///|
fn string_to_utf8_bytes(s : String) -> Bytes {
  let out : Array[Byte] = []
  for ch in s {
    let cp = ch.to_int()
    if cp < 0x80 {
      out.push(cp.to_byte())
    } else if cp < 0x800 {
      out.push((0xC0 | (cp >> 6)).to_byte())
      out.push((0x80 | (cp & 0x3F)).to_byte())
    } else if cp < 0x10000 {
      out.push((0xE0 | (cp >> 12)).to_byte())
      out.push((0x80 | ((cp >> 6) & 0x3F)).to_byte())
      out.push((0x80 | (cp & 0x3F)).to_byte())
    } else {
      out.push((0xF0 | (cp >> 18)).to_byte())
      out.push((0x80 | ((cp >> 12) & 0x3F)).to_byte())
      out.push((0x80 | ((cp >> 6) & 0x3F)).to_byte())
      out.push((0x80 | (cp & 0x3F)).to_byte())
    }
  }
  Bytes::from_array(out)
}

///|
fn concat_bytes(a : Bytes, b : Bytes) -> Bytes {
  let la = a.length()
  let lb = b.length()
  let out = FixedArray::make(la + lb, b'\x00')
  for i in 0..<la {
    out[i] = a[i]
  }
  for i in 0..<lb {
    out[la + i] = b[i]
  }
  Bytes::from_array(out)
}

///|
fn constant_time_eq(a : Bytes, b : Bytes) -> Bool {
  if a.length() != b.length() {
    return false
  }
  let mut diff = 0
  for i in 0..<a.length() {
    diff = diff | (a[i].to_int() ^ b[i].to_int())
  }
  diff == 0
}

///|
fn format_key_id_hex(key_id : Bytes) -> String {
  let hex = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F',
  ]
  // Minisign displays the 8-byte key_id as a little-endian uint64 in uppercase hex.
  let buf = StringBuilder(capacity=16)
  for i = 7; i >= 0; i = i - 1 {
    let b = key_id[i].to_int()
    buf.write_char(hex[(b >> 4) & 0xF])
    buf.write_char(hex[b & 0xF])
  }
  buf.to_string()
}

///|
/// Parse a standard 4-line Minisign `.minisig` signature file.
pub fn Signature::from_box(content : String) -> Signature raise MinisignError {
  let lines = split_lines_trimmed(content)
  if lines.length() != 4 {
    raise InvalidSignatureFormat(
      "expected 4 lines in signature box, got \{lines.length()}",
    )
  }
  let untrusted_comment = match
    strip_prefix(lines[0], untrusted_comment_prefix) {
    Some(c) => c
    None =>
      raise InvalidSignatureFormat(
        "line 1 must start with 'untrusted comment: '",
      )
  }
  let sig_bin = @base64.decode(lines[1]) catch {
    _ => raise InvalidSignatureFormat("invalid base64 on line 2")
  }
  if sig_bin.length() != 74 {
    raise InvalidSignatureFormat(
      "expected 74 decoded signature bytes, got \{sig_bin.length()}",
    )
  }
  let a0 = sig_bin[0]
  let a1 = sig_bin[1]
  let prehashed = if a0 == b'E' && a1 == b'D' {
    true
  } else if a0 == b'E' && a1 == b'd' {
    false
  } else {
    raise UnsupportedAlgorithm("unknown signature algorithm")
  }
  let key_id = sig_bin[2:10].to_owned()
  let signature = sig_bin[10:74].to_owned()
  let trusted_comment = match strip_prefix(lines[2], trusted_comment_prefix) {
    Some(c) => c
    None =>
      raise InvalidSignatureFormat("line 3 must start with 'trusted comment: '")
  }
  let global_signature = @base64.decode(lines[3]) catch {
    _ => raise InvalidSignatureFormat("invalid base64 on line 4")
  }
  if global_signature.length() != 64 {
    raise InvalidSignatureFormat(
      "expected 64 global signature bytes, got \{global_signature.length()}",
    )
  }
  {
    prehashed,
    key_id,
    signature,
    untrusted_comment,
    trusted_comment,
    global_signature,
  }
}

///|
/// Serialize this signature to the standard 4-line `.minisig` text box format.
pub fn Signature::to_box(self : Signature) -> String {
  let bin = FixedArray::make(74, b'\x00')
  bin[0] = b'E'
  bin[1] = if self.prehashed { b'D' } else { b'd' }
  for i in 0..<8 {
    bin[2 + i] = self.key_id[i]
  }
  for i in 0..<64 {
    bin[10 + i] = self.signature[i]
  }
  let sig_b64 = @base64.encode(Bytes::from_array(bin))
  let global_b64 = @base64.encode(self.global_signature)
  "\{untrusted_comment_prefix}\{self.untrusted_comment}\n\{sig_b64}\n\{trusted_comment_prefix}\{self.trusted_comment}\n\{global_b64}\n"
}

///|
pub fn Signature::is_prehashed(self : Signature) -> Bool {
  self.prehashed
}

///|
pub fn Signature::key_id_bytes(self : Signature) -> Bytes {
  self.key_id
}

///|
pub fn Signature::key_id_hex(self : Signature) -> String {
  format_key_id_hex(self.key_id)
}

///|
pub fn Signature::untrusted_comment(self : Signature) -> String {
  self.untrusted_comment
}

///|
pub fn Signature::trusted_comment(self : Signature) -> String {
  self.trusted_comment
}
