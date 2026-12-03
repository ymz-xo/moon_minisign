///|
/// Errors raised during Minisign key/signature parsing, decryption, signing, or verification.
#derive(Eq, Debug)
pub suberror MinisignError {
  InvalidPublicKeyFormat(String)
  InvalidSecretKeyFormat(String)
  InvalidSignatureFormat(String)
  UnsupportedAlgorithm(String)
  UnsupportedKdf(String)
  UnsupportedChecksum(String)
  InvalidKeyId
  KeyIdMismatch
  InvalidChecksum
  InvalidSignature
  InvalidTrustedCommentSignature
  LegacySignatureDisallowed
  MissingPassword
  CryptoError(String)
}
