///|
fn cleanup_temp(path : String) -> Unit {
  @fs.remove_file(path) catch {
    _ => ()
  }
}

///|
test "cli end-to-end minisign -G/-S/-V/-Q/-R/-C and --keyring workflow" {
  let prefix = "_tmp_cli_test_"
  let pub_path = "\{prefix}1.pub"
  let pub_recreated = "\{prefix}1_recreated.pub"
  let sec_path = "\{prefix}1.key"
  let sec_rotated = "\{prefix}1_rot.key"
  let sec_plain = "\{prefix}1_plain.key"
  let msg_path = "\{prefix}payload.bin"
  let sig_path = "\{prefix}payload.bin.minisig"
  let pub2_path = "\{prefix}2.pub"
  let sec2_path = "\{prefix}2.key"
  let keyring_path = "\{prefix}keyring.txt"
  let run_result : Result[Unit, Error] = try {
    // 1. Generate encrypted keypair (-G) and secondary unencrypted keypair
    match
      run_cli(["-G", "-p", pub_path, "-s", sec_path, "--password", "pw-alpha"]) {
      Ok(out) => assert_true(out.contains("Generated Minisign keypair"))
      Err(e) => fail("-G failed: \{e}")
    }
    match run_cli(["generate", "-p", pub2_path, "-s", sec2_path, "-W", "-q"]) {
      Ok(out) => assert_eq(out, "")
      Err(e) => fail("generate -W failed: \{e}")
    }
    // 2. Write payload and sign (-S -H)
    @fs.write_string_to_file(msg_path, "moon_minisign CLI end-to-end payload")
    match
      run_cli([
        "-S", "-H", "-m", msg_path, "-s", sec_path, "-x", sig_path, "--password",
        "pw-alpha", "-t", "release:v0.2.0\tfile:payload.bin",
      ]) {
      Ok(out) => assert_true(out.contains("Signed"))
      Err(e) => fail("-S failed: \{e}")
    }
    // 3. Verify (-V, -V -Q, and -V -q)
    match
      run_cli(["-V", "-H", "-m", msg_path, "-p", pub_path, "-x", sig_path]) {
      Ok(out) => assert_true(out.contains("release:v0.2.0"))
      Err(e) => fail("-V failed: \{e}")
    }
    match
      run_cli(["-V", "-Q", "-m", msg_path, "-p", pub_path, "-x", sig_path]) {
      Ok(out) => assert_eq(out, "release:v0.2.0\tfile:payload.bin")
      Err(e) => fail("-V -Q failed: \{e}")
    }
    match
      run_cli(["-V", "-q", "-m", msg_path, "-p", pub_path, "-x", sig_path]) {
      Ok(out) => assert_eq(out, "")
      Err(e) => fail("-V -q failed: \{e}")
    }
    // 4. Recreate public key from secret key (-R) and verify exact match
    match
      run_cli([
        "-R", "-s", sec_path, "-p", pub_recreated, "--password", "pw-alpha",
      ]) {
      Ok(out) => assert_true(out.contains("Recreated public key"))
      Err(e) => fail("-R failed: \{e}")
    }
    let orig_pub_txt = @fs.read_file_to_string(pub_path)
    let rec_pub_txt = @fs.read_file_to_string(pub_recreated)
    assert_eq(orig_pub_txt, rec_pub_txt)
    // 5. Rotate password (-C) and confirm old password fails while new password signs
    match
      run_cli([
        "-C", "-s", sec_path, "-o", sec_rotated, "--password", "pw-alpha", "--new-password",
        "pw-beta",
      ]) {
      Ok(out) => assert_true(out.contains("Updated secret key password"))
      Err(e) => fail("-C failed: \{e}")
    }
    match
      run_cli([
        "-S", "-m", msg_path, "-s", sec_rotated, "--password", "pw-alpha",
      ]) {
      Ok(_) => fail("old password should have been rejected")
      Err(e) => assert_true(e.contains("wrong password"))
    }
    // Strip password (-C -W)
    match
      run_cli([
        "-C", "-s", sec_rotated, "-o", sec_plain, "--password", "pw-beta", "-W",
      ]) {
      Ok(out) => assert_true(out.contains("Removed password protection"))
      Err(e) => fail("-C -W failed: \{e}")
    }
    // 6. Multi-key keyring verification (--keyring)
    let pub2_txt = @fs.read_file_to_string(pub2_path)
    @fs.write_string_to_file(
      keyring_path,
      "# Maintainer keyring\n\{pub2_txt}\n\{orig_pub_txt}\n",
    )
    match
      run_cli([
        "verify", "-m", msg_path, "--keyring", keyring_path, "-x", sig_path, "-Q",
      ]) {
      Ok(out) => assert_eq(out, "release:v0.2.0\tfile:payload.bin")
      Err(e) => fail("--keyring verify failed: \{e}")
    }
    // 7. Inspect commands
    match run_cli(["inspect-sig", sig_path]) {
      Ok(out) => assert_true(out.contains("ED (prehashed BLAKE2b-512)"))
      Err(e) => fail("inspect-sig failed: \{e}")
    }
    match run_cli(["inspect-pub", pub_path]) {
      Ok(out) => assert_true(out.contains("Ed (Ed25519)"))
      Err(e) => fail("inspect-pub failed: \{e}")
    }
    Ok(())
  } catch {
    e => Err(e)
  }
  cleanup_temp(pub_path)
  cleanup_temp(pub_recreated)
  cleanup_temp(sec_path)
  cleanup_temp(sec_rotated)
  cleanup_temp(sec_plain)
  cleanup_temp(msg_path)
  cleanup_temp(sig_path)
  cleanup_temp(pub2_path)
  cleanup_temp(sec2_path)
  cleanup_temp(keyring_path)
  match run_result {
    Ok(_) => ()
    Err(e) => raise e
  }
}
