///|
test "cli help, version, and unknown command dispatch" {
  match run_cli(["--help"]) {
    Ok(s) => assert_true(s.contains("moon_minisign 0.2.0"))
    Err(e) => fail("unexpected error: \{e}")
  }
  match run_cli(["-v"]) {
    Ok(s) => assert_true(s.contains("minisign 0.12"))
    Err(e) => fail("unexpected error: \{e}")
  }
  match run_cli(["not-a-command"]) {
    Ok(_) => fail("expected error for unknown command")
    Err(e) => assert_true(e.contains("unknown command"))
  }
}
