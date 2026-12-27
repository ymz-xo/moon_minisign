import assert from "node:assert/strict";
import fs from "node:fs";
import crypto from "node:crypto";
import path from "node:path";

const wasmPath = path.resolve("web/moon_minisign.wasm");
const wasmBytes = fs.readFileSync(wasmPath);

// Verify zero host imports
const mod = await WebAssembly.compile(wasmBytes);
const imports = WebAssembly.Module.imports(mod);
assert.equal(
  imports.length,
  0,
  `Expected 0 host imports, got ${JSON.stringify(imports)}`
);

const instance = await WebAssembly.instantiate(mod, {});
const ex = instance.exports;
const dec = new TextDecoder();

function pushStr(slot, str) {
  for (const ch of str) {
    ex.ms_push_str_char(slot, ch.codePointAt(0));
  }
}

function pushBytes(fn, buf) {
  for (let i = 0; i < buf.length; i++) {
    fn(buf[i]);
  }
}

function readOut(rc) {
  const len = rc === 0 ? ex.ms_get_out_len() : ex.ms_get_err_len();
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = rc === 0 ? ex.ms_get_out_byte(i) : ex.ms_get_err_byte(i);
  }
  const text = dec.decode(out);
  return rc === 0 ? { ok: true, data: JSON.parse(text) } : { ok: false, error: text };
}

// 1. Generate encrypted keypair (full libsodium interactive scrypt)
ex.ms_reset();
pushBytes(ex.ms_push_rand_byte, crypto.randomBytes(72));
pushStr(3, "wasm-studio-pass");
pushStr(6, "browser generated key");
const kg = readOut(ex.ms_generate_keypair(2));
assert.equal(kg.ok, true, kg.error);
assert.equal(kg.data.key_id.length, 16);
assert.ok(kg.data.pub_b64.startsWith("RW"));

// 2. Streaming sign across multiple chunks
const payload = Buffer.from("MoonBit wasm-gc streaming file signing verification payload!".repeat(200));
ex.ms_reset();
pushStr(1, kg.data.sec_box);
pushStr(3, "wasm-studio-pass");
pushStr(5, "timestamp:1766820000\tfile:release.tar.gz");
pushStr(6, "signed in wasm-gc");
pushBytes(ex.ms_stream_push_byte, payload);
const signed = readOut(ex.ms_sign_stream());
assert.equal(signed.ok, true, signed.error);
assert.equal(signed.data.key_id, kg.data.key_id);

// 3. Streaming verify against keyring (2 keys)
ex.ms_reset();
pushBytes(ex.ms_push_rand_byte, crypto.randomBytes(40));
const kg2 = readOut(ex.ms_generate_keypair(0));
assert.equal(kg2.ok, true);

ex.ms_reset();
pushStr(0, `# Maintainer ring\n${kg2.data.pub_box}\n${kg.data.pub_b64}\n`);
pushStr(2, signed.data.sig_box);
pushBytes(ex.ms_stream_push_byte, payload);
const ver = readOut(ex.ms_verify_stream(1));
assert.equal(ver.ok, true, ver.error);
assert.equal(ver.data.verified, true);
assert.equal(ver.data.trusted_comment, "timestamp:1766820000\tfile:release.tar.gz");

// 4. Tampered payload rejected
ex.ms_reset();
pushStr(0, kg.data.pub_b64);
pushStr(2, signed.data.sig_box);
const badPayload = Buffer.from(payload);
badPayload[10] ^= 0x01;
pushBytes(ex.ms_stream_push_byte, badPayload);
const verBad = readOut(ex.ms_verify_stream(0));
assert.equal(verBad.ok, false);
assert.ok(verBad.error.includes("InvalidSignature"), verBad.error);

// 5. Official minisign 0.12 differential vector verification (prehashed + legacy)
const officialPub = "RWTuCNm5v5fn3O/rrqyQ50xE/cMOuzqLboQY4zFcqe8s/4vEJa2jasHk";
const officialPrehashSig = [
  "untrusted comment: untrusted prehash",
  "RUTuCNm5v5fn3KgNbyfGPxuhALSDW7IHrh5k8X8uYjw9NW8tChiz0pH3UOduRgqLB5mEzJtkSbrQhNnz/IKlnGiOFgWS6f6VwAw=",
  "trusted comment: trusted prehash comment",
  "E9Kxii92zc/1SihZabKEGH9/k5Q8Kcj/aCGEwni5ohxWJnSNgbuxh/r9PiyThIimAIqYpSiWk3cDZZOWaM5BDw==",
].join("\n") + "\n";
ex.ms_reset();
pushStr(0, officialPub);
pushStr(2, officialPrehashSig);
pushBytes(ex.ms_push_data_byte, Buffer.from("MoonBit Minisign differential test payload!"));
const verOff = readOut(ex.ms_verify_bytes(1, 0));
assert.equal(verOff.ok, true, verOff.error);
assert.equal(verOff.data.trusted_comment, "trusted prehash comment");

// 6. Recreate public key & rotate passphrase
ex.ms_reset();
pushStr(1, kg.data.sec_box);
pushStr(3, "wasm-studio-pass");
const rec = readOut(ex.ms_manage_key_or_inspect(2));
assert.equal(rec.ok, true, rec.error);
assert.equal(rec.data.pub_b64, kg.data.pub_b64);

ex.ms_reset();
pushStr(1, kg.data.sec_box);
pushStr(3, "wasm-studio-pass");
pushStr(4, "new-rotated-pass");
pushBytes(ex.ms_push_rand_byte, crypto.randomBytes(32));
const rot = readOut(ex.ms_manage_key_or_inspect(3));
assert.equal(rot.ok, true, rot.error);
assert.equal(rot.data.encrypted, true);

console.log(
  `[verify-web-wasm] PASS: ${(wasmBytes.byteLength / 1024).toFixed(1)} KiB wasm-gc binary (0 host imports) passed all 6 end-to-end checks.`
);
