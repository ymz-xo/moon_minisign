///|
#derive(Eq, Debug)
pub suberror Base64Error {
  InvalidLength(Int32)
  InvalidCharacter(Char, Int32)
  InvalidPadding
  NonCanonicalPadding
}

///|
let alphabet : FixedArray[Char] = [
  'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P',
  'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'a', 'b', 'c', 'd', 'e', 'f',
  'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v',
  'w', 'x', 'y', 'z', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '+', '/',
]

///|
/// Encode raw bytes into standard RFC 4648 Base64 with '=' padding.
pub fn encode(data : Bytes) -> String {
  let len = data.length()
  if len == 0 {
    return ""
  }
  let buf = StringBuilder(capacity=(len + 2) / 3 * 4)
  let mut i = 0
  while i + 3 <= len {
    let b0 = data[i].to_int()
    let b1 = data[i + 1].to_int()
    let b2 = data[i + 2].to_int()
    let n = (b0 << 16) | (b1 << 8) | b2
    buf.write_char(alphabet[(n >> 18) & 0x3F])
    buf.write_char(alphabet[(n >> 12) & 0x3F])
    buf.write_char(alphabet[(n >> 6) & 0x3F])
    buf.write_char(alphabet[n & 0x3F])
    i += 3
  }
  let rem = len - i
  if rem == 1 {
    let b0 = data[i].to_int()
    buf.write_char(alphabet[(b0 >> 2) & 0x3F])
    buf.write_char(alphabet[(b0 << 4) & 0x3F])
    buf.write_char('=')
    buf.write_char('=')
  } else if rem == 2 {
    let b0 = data[i].to_int()
    let b1 = data[i + 1].to_int()
    buf.write_char(alphabet[(b0 >> 2) & 0x3F])
    buf.write_char(alphabet[((b0 << 4) | (b1 >> 4)) & 0x3F])
    buf.write_char(alphabet[(b1 << 2) & 0x3F])
    buf.write_char('=')
  }
  buf.to_string()
}

///|
fn decode_char(c : Char, idx : Int32) -> Int32 raise Base64Error {
  if c >= 'A' && c <= 'Z' {
    c.to_int() - 'A'.to_int()
  } else if c >= 'a' && c <= 'z' {
    c.to_int() - 'a'.to_int() + 26
  } else if c >= '0' && c <= '9' {
    c.to_int() - '0'.to_int() + 52
  } else if c == '+' {
    62
  } else if c == '/' {
    63
  } else {
    raise InvalidCharacter(c, idx)
  }
}

///|
/// Strictly decode standard RFC 4648 Base64 string (rejecting whitespace,
/// malformed padding, and non-zero trailing pad bits).
pub fn decode(input : String) -> Bytes raise Base64Error {
  let chars = input.to_array()
  let len = chars.length()
  if len == 0 {
    return b""
  }
  if len % 4 != 0 {
    raise InvalidLength(len)
  }
  let mut pad = 0
  if chars[len - 1] == '=' {
    pad += 1
    if chars[len - 2] == '=' {
      pad += 1
    }
  }
  let out_len = len / 4 * 3 - pad
  let out = FixedArray::make(out_len, b'\x00')
  let mut oi = 0
  let mut i = 0
  while i < len {
    let c0 = chars[i]
    let c1 = chars[i + 1]
    let c2 = chars[i + 2]
    let c3 = chars[i + 3]
    let is_last = i + 4 == len
    if c0 == '=' || c1 == '=' {
      raise InvalidPadding
    }
    let v0 = decode_char(c0, i)
    let v1 = decode_char(c1, i + 1)
    if c2 == '=' {
      if !is_last || c3 != '=' {
        raise InvalidPadding
      }
      if (v1 & 0x0F) != 0 {
        raise NonCanonicalPadding
      }
      out[oi] = ((v0 << 2) | (v1 >> 4)).to_byte()
      oi += 1
    } else if c3 == '=' {
      if !is_last {
        raise InvalidPadding
      }
      let v2 = decode_char(c2, i + 2)
      if (v2 & 0x03) != 0 {
        raise NonCanonicalPadding
      }
      out[oi] = ((v0 << 2) | (v1 >> 4)).to_byte()
      out[oi + 1] = (((v1 & 0x0F) << 4) | (v2 >> 2)).to_byte()
      oi += 2
    } else {
      let v2 = decode_char(c2, i + 2)
      let v3 = decode_char(c3, i + 3)
      out[oi] = ((v0 << 2) | (v1 >> 4)).to_byte()
      out[oi + 1] = (((v1 & 0x0F) << 4) | (v2 >> 2)).to_byte()
      out[oi + 2] = (((v2 & 0x03) << 6) | v3).to_byte()
      oi += 3
    }
    i += 4
  }
  Bytes::from_array(out)
}
