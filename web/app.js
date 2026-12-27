const OFFICIAL_VECTOR = {
  pubBox:
    "untrusted comment: minisign public key DCE797BFB9D908EE\n" +
    "RWTuCNm5v5fn3O/rrqyQ50xE/cMOuzqLboQY4zFcqe8s/4vEJa2jasHk\n",
  prehashSig:
    "untrusted comment: untrusted prehash\n" +
    "RUTuCNm5v5fn3KgNbyfGPxuhALSDW7IHrh5k8X8uYjw9NW8tChiz0pH3UOduRgqLB5mEzJtkSbrQhNnz/IKlnGiOFgWS6f6VwAw=\n" +
    "trusted comment: trusted prehash comment\n" +
    "E9Kxii92zc/1SihZabKEGH9/k5Q8Kcj/aCGEwni5ohxWJnSNgbuxh/r9PiyThIimAIqYpSiWk3cDZZOWaM5BDw==\n",
  payload: "MoonBit Minisign differential test payload!",
  demoEncKey:
    "untrusted comment: minisign encrypted secret key\n" +
    "RWRTY0IyevNiAqZux8rlciQGb2EH2w28rvNDDgBpIp4EIBR4oTcAAAgAAAAAAAAAAAEAAAAAa4+HsBSRGQL02bvk3M/vexYiHgLp3yhKMqUIuK6fFN6B7PW59cgac1HP6FktKKZ94KrPShaDtxvqgDVfCQqNZDybX4hgKLA6/aRKYRuDEmB2T3bGqCQryWY2o1RrZJAr8MwsUBS3V4U=\n",
  demoEncPw: "moonbit-rocks",
};

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

let ex = null;
let verifyFileObj = null;
let signFileObj = null;

function $(id) {
  return document.getElementById(id);
}

function escapeHtml(s) {
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function pushStr(slot, str) {
  for (const ch of str) {
    ex.ms_push_str_char(slot, ch.codePointAt(0));
  }
}

function pushBytes(fn, u8) {
  for (let i = 0; i < u8.length; i++) {
    fn(u8[i]);
  }
}

async function streamFileToWasm(file) {
  const chunkSize = 65536;
  let offset = 0;
  while (offset < file.size) {
    const slice = file.slice(offset, offset + chunkSize);
    const buf = new Uint8Array(await slice.arrayBuffer());
    pushBytes(ex.ms_stream_push_byte, buf);
    offset += buf.length;
  }
}

function readWasmResult(rc) {
  const len = rc === 0 ? ex.ms_get_out_len() : ex.ms_get_err_len();
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = rc === 0 ? ex.ms_get_out_byte(i) : ex.ms_get_err_byte(i);
  }
  const text = utf8Dec.decode(out);
  return rc === 0 ? { ok: true, data: JSON.parse(text) } : { ok: false, error: text };
}

function downloadText(filename, content) {
  const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function renderError(el, title, msg) {
  el.className = "result-card err";
  el.innerHTML = `<div class="result-title">✖ ${escapeHtml(title)}</div><div class="kv-v">${escapeHtml(msg)}</div>`;
}

// Tabs
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    const target = btn.dataset.tab;
    document.querySelectorAll(".tab").forEach((b) => {
      b.classList.toggle("active", b === btn);
      b.setAttribute("aria-selected", String(b === btn));
    });
    document.querySelectorAll(".panel").forEach((p) => {
      p.classList.toggle("active", p.id === `panel-${target}`);
    });
  });
});

// File selectors
$("verify-file").addEventListener("change", (e) => {
  const file = e.target.files?.[0] || null;
  verifyFileObj = file;
  if (file) {
    $("verify-file-banner").textContent = `Selected file: ${file.name} (${file.size.toLocaleString()} bytes) — will stream in 64 KiB chunks`;
    $("verify-file-banner").classList.remove("hidden");
    $("verify-text").classList.add("hidden");
    $("verify-clear-file").classList.remove("hidden");
  }
});

$("verify-clear-file").addEventListener("click", () => {
  verifyFileObj = null;
  $("verify-file").value = "";
  $("verify-file-banner").classList.add("hidden");
  $("verify-text").classList.remove("hidden");
  $("verify-clear-file").classList.add("hidden");
});

$("sign-file").addEventListener("change", (e) => {
  const file = e.target.files?.[0] || null;
  signFileObj = file;
  if (file) {
    const ts = Math.floor(Date.now() / 1000);
    $("sign-tc").value = `timestamp:${ts}\tfile:${file.name}`;
    $("sign-file-banner").textContent = `Selected file: ${file.name} (${file.size.toLocaleString()} bytes) — will stream in 64 KiB chunks`;
    $("sign-file-banner").classList.remove("hidden");
    $("sign-text").classList.add("hidden");
    $("sign-clear-file").classList.remove("hidden");
  }
});

$("sign-clear-file").addEventListener("click", () => {
  signFileObj = null;
  $("sign-file").value = "";
  $("sign-file-banner").classList.add("hidden");
  $("sign-text").classList.remove("hidden");
  $("sign-clear-file").classList.add("hidden");
});

// Verify action
async function runVerify() {
  if (!ex) return;
  const t0 = performance.now();
  const useKeyring = $("verify-keyring-mode").checked ? 1 : 0;
  const allowLegacy = $("verify-allow-legacy").checked ? 1 : 0;
  ex.ms_reset();
  pushStr(0, $("verify-pk").value);
  pushStr(2, $("verify-sig").value);

  let res;
  if (verifyFileObj) {
    await streamFileToWasm(verifyFileObj);
    res = readWasmResult(ex.ms_verify_stream(useKeyring));
  } else {
    const bytes = utf8Enc.encode($("verify-text").value);
    pushBytes(ex.ms_push_data_byte, bytes);
    res = readWasmResult(ex.ms_verify_bytes(allowLegacy, useKeyring));
  }
  const ms = (performance.now() - t0).toFixed(1);
  const outEl = $("verify-result");

  if (!res.ok) {
    renderError(outEl, `Verification Rejected (${ms} ms)`, res.error);
    return;
  }
  const d = res.data;
  outEl.className = "result-card ok";
  outEl.innerHTML = `
    <div class="result-title">✔ Signature &amp; Trusted Comment Verified (${ms} ms)</div>
    <div class="kv-grid">
      <div class="kv-k">Algorithm</div><div class="kv-v">${escapeHtml(d.algorithm)}</div>
      <div class="kv-k">Key ID</div><div class="kv-v">${escapeHtml(d.key_id)}</div>
      <div class="kv-k">Trusted Comment</div><div class="kv-v">${escapeHtml(d.trusted_comment)}</div>
      <div class="kv-k">Untrusted Comment</div><div class="kv-v">${escapeHtml(d.untrusted_comment)}</div>
      <div class="kv-k">Matched Public Key</div><div class="kv-v">${escapeHtml(d.signer_comment)}</div>
    </div>`;
}

$("btn-verify").addEventListener("click", runVerify);

$("btn-load-official").addEventListener("click", () => {
  verifyFileObj = null;
  $("verify-file").value = "";
  $("verify-file-banner").classList.add("hidden");
  $("verify-text").classList.remove("hidden");
  $("verify-clear-file").classList.add("hidden");
  $("verify-keyring-mode").checked = false;
  $("verify-pk").value = OFFICIAL_VECTOR.pubBox;
  $("verify-sig").value = OFFICIAL_VECTOR.prehashSig;
  $("verify-text").value = OFFICIAL_VECTOR.payload;
  runVerify();
});

$("btn-tamper-payload").addEventListener("click", () => {
  if (verifyFileObj) $("verify-clear-file").click();
  $("verify-text").value = OFFICIAL_VECTOR.payload + " [TAMPERED]";
  runVerify();
});

$("btn-tamper-comment").addEventListener("click", () => {
  $("verify-sig").value = OFFICIAL_VECTOR.prehashSig.replace(
    "trusted prehash comment",
    "evil forged comment"
  );
  runVerify();
});

// Sign action
$("btn-sign-load-demo").addEventListener("click", () => {
  $("sign-sk").value = OFFICIAL_VECTOR.demoEncKey;
  $("sign-pw").value = OFFICIAL_VECTOR.demoEncPw;
});

$("btn-sign").addEventListener("click", async () => {
  if (!ex) return;
  const t0 = performance.now();
  const prehashed = $("sign-prehashed").checked ? 1 : 0;
  ex.ms_reset();
  pushStr(1, $("sign-sk").value);
  pushStr(3, $("sign-pw").value);
  pushStr(5, $("sign-tc").value);
  pushStr(6, $("sign-uc").value);

  let res;
  let filename = "payload.txt.minisig";
  if (signFileObj) {
    filename = `${signFileObj.name}.minisig`;
    await streamFileToWasm(signFileObj);
    res = readWasmResult(ex.ms_sign_stream());
  } else {
    pushBytes(ex.ms_push_data_byte, utf8Enc.encode($("sign-text").value));
    res = readWasmResult(ex.ms_sign_bytes(prehashed));
  }
  const ms = (performance.now() - t0).toFixed(1);
  const outEl = $("sign-result");
  if (!res.ok) {
    renderError(outEl, `Signing Failed (${ms} ms)`, res.error);
    return;
  }
  const d = res.data;
  outEl.className = "result-card ok";
  outEl.innerHTML = `
    <div class="result-title">✔ Signed Successfully (${ms} ms · Key ID ${escapeHtml(d.key_id)})</div>
    <pre class="code-out">${escapeHtml(d.sig_box)}</pre>
    <div class="action-bar">
      <button id="btn-dl-sig" class="btn secondary small" type="button">Download ${escapeHtml(filename)}</button>
      <button id="btn-copy-to-verify" class="btn secondary small" type="button">Send Signature to Verify Tab</button>
    </div>`;
  $("btn-dl-sig").addEventListener("click", () => downloadText(filename, d.sig_box));
  $("btn-copy-to-verify").addEventListener("click", () => {
    $("verify-sig").value = d.sig_box;
    if (!signFileObj) {
      $("verify-clear-file").click();
      $("verify-text").value = $("sign-text").value;
    }
    document.querySelector('.tab[data-tab="verify"]').click();
  });
});

// Keygen action
$("btn-keygen").addEventListener("click", () => {
  if (!ex) return;
  const mode = Number($("kg-mode").value);
  const t0 = performance.now();
  const rand = new Uint8Array(mode === 0 ? 40 : 72);
  crypto.getRandomValues(rand);
  ex.ms_reset();
  pushBytes(ex.ms_push_rand_byte, rand);
  pushStr(3, $("kg-pw").value);
  pushStr(6, $("kg-comment").value);
  const res = readWasmResult(ex.ms_generate_keypair(mode));
  const ms = (performance.now() - t0).toFixed(1);
  const outEl = $("kg-result");
  if (!res.ok) {
    renderError(outEl, `Key Generation Failed (${ms} ms)`, res.error);
    return;
  }
  const d = res.data;
  outEl.className = "result-card ok";
  outEl.innerHTML = `
    <div class="result-title">✔ Generated Keypair (${ms} ms · Key ID ${escapeHtml(d.key_id)})</div>
    <div class="kv-grid">
      <div class="kv-k">Public Key (-P)</div><div class="kv-v">${escapeHtml(d.pub_b64)}</div>
    </div>
    <pre class="code-out">${escapeHtml(d.pub_box)}</pre>
    <pre class="code-out">${escapeHtml(d.sec_box)}</pre>
    <div class="action-bar">
      <button id="btn-dl-pub" class="btn secondary small" type="button">Download minisign.pub</button>
      <button id="btn-dl-key" class="btn secondary small" type="button">Download minisign.key</button>
      <button id="btn-use-kp" class="btn primary small" type="button">Load into Sign &amp; Verify Tabs</button>
    </div>`;
  $("btn-dl-pub").addEventListener("click", () => downloadText("minisign.pub", d.pub_box));
  $("btn-dl-key").addEventListener("click", () => downloadText("minisign.key", d.sec_box));
  $("btn-use-kp").addEventListener("click", () => {
    $("verify-pk").value = d.pub_box;
    $("sign-sk").value = d.sec_box;
    $("sign-pw").value = mode === 0 ? "" : $("kg-pw").value;
    $("tool-sk").value = d.sec_box;
    $("tool-old-pw").value = mode === 0 ? "" : $("kg-pw").value;
    document.querySelector('.tab[data-tab="sign"]').click();
  });
});

// Key tools & inspector
$("btn-recreate-pub").addEventListener("click", () => {
  if (!ex) return;
  ex.ms_reset();
  pushStr(1, $("tool-sk").value);
  pushStr(3, $("tool-old-pw").value);
  const res = readWasmResult(ex.ms_manage_key_or_inspect(2));
  const outEl = $("tool-key-result");
  if (!res.ok) return renderError(outEl, "Recreate Public Key Failed", res.error);
  outEl.className = "result-card ok";
  outEl.innerHTML = `<div class="result-title">✔ Recreated Public Key (${escapeHtml(res.data.key_id)})</div><pre class="code-out">${escapeHtml(res.data.pub_box)}</pre>`;
});

$("btn-rotate-pw").addEventListener("click", () => {
  if (!ex) return;
  const salt = new Uint8Array(32);
  crypto.getRandomValues(salt);
  ex.ms_reset();
  pushStr(1, $("tool-sk").value);
  pushStr(3, $("tool-old-pw").value);
  pushStr(4, $("tool-new-pw").value);
  pushBytes(ex.ms_push_rand_byte, salt);
  const res = readWasmResult(ex.ms_manage_key_or_inspect(3));
  const outEl = $("tool-key-result");
  if (!res.ok) return renderError(outEl, "Passphrase Rotation Failed", res.error);
  const label = res.data.encrypted ? "Updated Encrypted .key" : "Stripped Password (-W .key)";
  outEl.className = "result-card ok";
  outEl.innerHTML = `<div class="result-title">✔ ${label}</div><pre class="code-out">${escapeHtml(res.data.sec_box)}</pre>`;
});

$("btn-inspect-sig").addEventListener("click", () => {
  if (!ex) return;
  ex.ms_reset();
  pushStr(2, $("tool-inspect-input").value);
  const res = readWasmResult(ex.ms_manage_key_or_inspect(0));
  const outEl = $("tool-inspect-result");
  if (!res.ok) return renderError(outEl, "Invalid Signature", res.error);
  const d = res.data;
  outEl.className = "result-card ok";
  outEl.innerHTML = `
    <div class="result-title">Signature Metadata</div>
    <div class="kv-grid">
      <div class="kv-k">Algorithm</div><div class="kv-v">${escapeHtml(d.algorithm)}</div>
      <div class="kv-k">Key ID</div><div class="kv-v">${escapeHtml(d.key_id)}</div>
      <div class="kv-k">Trusted Comment</div><div class="kv-v">${escapeHtml(d.trusted_comment)}</div>
      <div class="kv-k">Untrusted Comment</div><div class="kv-v">${escapeHtml(d.untrusted_comment)}</div>
    </div>`;
});

$("btn-inspect-pub").addEventListener("click", () => {
  if (!ex) return;
  ex.ms_reset();
  pushStr(0, $("tool-inspect-input").value);
  const res = readWasmResult(ex.ms_manage_key_or_inspect(1));
  const outEl = $("tool-inspect-result");
  if (!res.ok) return renderError(outEl, "Invalid Public Key", res.error);
  const d = res.data;
  outEl.className = "result-card ok";
  outEl.innerHTML = `
    <div class="result-title">Public Key Metadata</div>
    <div class="kv-grid">
      <div class="kv-k">Algorithm</div><div class="kv-v">${escapeHtml(d.algorithm)}</div>
      <div class="kv-k">Key ID</div><div class="kv-v">${escapeHtml(d.key_id)}</div>
      <div class="kv-k">Base64 (-P)</div><div class="kv-v">${escapeHtml(d.pub_b64)}</div>
      <div class="kv-k">Comment</div><div class="kv-v">${escapeHtml(d.untrusted_comment)}</div>
    </div>`;
});

// Boot Wasm-GC
async function boot() {
  $("verify-pk").value = OFFICIAL_VECTOR.pubBox;
  $("verify-sig").value = OFFICIAL_VECTOR.prehashSig;
  $("verify-text").value = OFFICIAL_VECTOR.payload;
  $("tool-inspect-input").value = OFFICIAL_VECTOR.prehashSig;

  try {
    const resp = await fetch("./moon_minisign.wasm?v=0.3.0");
    if (!resp.ok) throw new Error(`HTTP ${resp.status} loading moon_minisign.wasm`);
    const bytes = await resp.arrayBuffer();
    const { instance } = await WebAssembly.instantiate(bytes, {});
    ex = instance.exports;

    const kb = (bytes.byteLength / 1024).toFixed(1);
    $("wasm-badge").classList.remove("loading");
    $("wasm-badge").classList.add("ready");
    $("wasm-status").textContent = `wasm-gc · ${kb} KiB · 0 imports`;
    await runVerify();
  } catch (err) {
    $("wasm-badge").classList.remove("loading");
    $("wasm-badge").classList.add("error");
    $("wasm-status").textContent = "wasm-gc error";
    $("boot-error").textContent = `Failed to load MoonBit wasm-gc module (requires a Wasm-GC browser such as Chrome 119+, Firefox 120+, or Safari 18.2+): ${err.message}`;
    $("boot-error").classList.remove("hidden");
  }
}

boot();
