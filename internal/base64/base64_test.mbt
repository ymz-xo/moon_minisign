///|
test "rfc4648 test vectors" {
  assert_eq(@base64.encode(b""), "")
  assert_eq(@base64.encode(b"f"), "Zg==")
  assert_eq(@base64.encode(b"fo"), "Zm8=")
  assert_eq(@base64.encode(b"foo"), "Zm9v")
  assert_eq(@base64.encode(b"foob"), "Zm9vYg==")
  assert_eq(@base64.encode(b"fooba"), "Zm9vYmE=")
  assert_eq(@base64.encode(b"foobar"), "Zm9vYmFy")
  assert_eq(@base64.decode(""), b"")
  assert_eq(@base64.decode("Zg=="), b"f")
  assert_eq(@base64.decode("Zm8="), b"fo")
  assert_eq(@base64.decode("Zm9v"), b"foo")
  assert_eq(@base64.decode("Zm9vYg=="), b"foob")
  assert_eq(@base64.decode("Zm9vYmE="), b"fooba")
  assert_eq(@base64.decode("Zm9vYmFy"), b"foobar")
}

///|
test "reject invalid and non-canonical base64" {
  let r1 = Ok(@base64.decode("abc")) catch { e => Err(e) }
  assert_true(r1 is Err(@base64.InvalidLength(3)))
  let r2 = Ok(@base64.decode("Zh==")) catch { e => Err(e) }
  assert_true(r2 is Err(@base64.NonCanonicalPadding))
  let r3 = Ok(@base64.decode("Zm9=")) catch { e => Err(e) }
  assert_true(r3 is Err(@base64.NonCanonicalPadding))
  let r4 = Ok(@base64.decode("Zg==Zg==")) catch { e => Err(e) }
  assert_true(r4 is Err(@base64.InvalidPadding))
  let r5 = Ok(@base64.decode("Zm9!")) catch { e => Err(e) }
  assert_true(r5 is Err(@base64.InvalidCharacter('!', 3)))
}
