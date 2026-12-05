/* CipherVault front-end. No dependencies. */
(() => {
  "use strict";
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const csrf = () => document.querySelector('meta[name="csrf-token"]').content;
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // ---------- helpers
  function h(tag, attrs = {}, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === false || v == null) continue;
      if (k === "class") el.className = v;
      else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? "" : v);
    }
    kids.flat().forEach((k) => el.append(k instanceof Node ? k : document.createTextNode(k)));
    return el;
  }
  function toast(msg, type = "info") {
    const t = h("div", { class: "toast " + type }, msg);
    $("#toasts").append(t);
    setTimeout(() => t.remove(), type === "error" ? 7000 : 4000);
  }
  function fmtBytes(n) {
    const u = ["B", "KB", "MB", "GB"]; let i = 0; n = Number(n) || 0;
    while (n >= 1024 && i < 3) { n /= 1024; i++; }
    return (i ? n.toFixed(1) : n) + " " + u[i];
  }
  function fmtTime(iso) {
    const d = new Date(iso);
    return isNaN(d) ? iso : d.toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
  }
  async function api(url, opts = {}) {
    const headers = { "X-CSRF-Token": csrf(), ...(opts.headers || {}) };
    let body = opts.body;
    if (body && !(body instanceof FormData)) { headers["Content-Type"] = "application/json"; body = JSON.stringify(body); }
    const res = await fetch(url, { ...opts, headers, body, credentials: "same-origin" });
    return res;
  }
  async function apiJson(url, opts) {
    const res = await api(url, opts);
    let data = {};
    try { data = await res.json(); } catch (_) { /* non-JSON */ }
    if (res.status === 401) { location.href = "/login?next=" + encodeURIComponent(location.pathname); throw new Error("auth"); }
    if (!res.ok) { const e = new Error(data.error || "Something went wrong."); e.field = data.field; throw e; }
    return data;
  }
  function saveBlob(blob, name) {
    const url = URL.createObjectURL(blob);
    const a = h("a", { href: url, download: name });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }
  function showFieldError(form, field, msg) {
    const el = $(`[data-error-for="${field}"]`, form);
    if (el) { el.textContent = msg; el.hidden = false; }
    const input = form.elements[field]; if (input && input.classList) input.classList.add("invalid");
  }
  function clearErrors(form) {
    $$(".field-error", form).forEach((e) => { e.hidden = true; e.textContent = ""; });
    $$(".invalid", form).forEach((e) => e.classList.remove("invalid"));
  }

  // ---------- generic UI
  function initChrome() {
    $$("time[data-time]").forEach((t) => { t.textContent = fmtTime(t.dataset.time); });
    $$("[data-width]").forEach((el) => { el.style.width = el.dataset.width + "%"; });

    const toggle = $("#nav-toggle"), side = $("#sidebar"), scrim = $("#scrim");
    if (toggle && side) {
      const set = (open) => { side.classList.toggle("open", open); scrim.hidden = !open; toggle.setAttribute("aria-expanded", String(open)); };
      toggle.addEventListener("click", () => set(!side.classList.contains("open")));
      scrim.addEventListener("click", () => set(false));
      document.addEventListener("keydown", (e) => { if (e.key === "Escape") set(false); });
    }

    $$("[data-toggle-password]").forEach((btn) => btn.addEventListener("click", () => {
      const input = document.getElementById(btn.dataset.togglePassword);
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.textContent = show ? "Hide" : "Show";
    }));

    $$("[data-generate-for]").forEach((btn) => btn.addEventListener("click", () => {
      const pw = generatePassphrase();
      const input = document.getElementById(btn.dataset.generateFor);
      input.value = pw; input.type = "text";
      const confirm = document.getElementById("confirm_password"); if (confirm) confirm.value = pw;
      const show = $(`[data-toggle-password="${input.id}"]`); if (show) show.textContent = "Hide";
      input.dispatchEvent(new Event("input"));
      toast("Password generated. Save it somewhere safe before you continue.", "success");
    }));

    $$("[data-meter-for]").forEach((meter) => {
      const input = document.getElementById(meter.dataset.meterFor);
      const text = $(`[data-meter-text-for="${input.id}"]`);
      input.addEventListener("input", () => {
        const s = strength(input.value);
        const bar = $("span", meter);
        bar.style.width = s.pct + "%"; bar.style.background = s.color;
        if (text && input.value) text.textContent = "Strength: " + s.label;
      });
    });

    $$("form[data-validate]").forEach((form) => form.addEventListener("submit", (e) => {
      clearErrors(form);
      for (const input of $$("input[required]", form)) {
        if (!input.value.trim()) { e.preventDefault(); input.classList.add("invalid"); input.focus(); toast("Please fill in all fields.", "error"); return; }
      }
      const pw = form.elements.password, cf = form.elements.confirm_password;
      if (cf && pw.value !== cf.value) { e.preventDefault(); cf.classList.add("invalid"); cf.focus(); toast("The two passwords do not match.", "error"); }
    }));
  }

  function strength(pw) {
    let score = 0;
    if (pw.length >= 8) score++; if (pw.length >= 12) score++; if (pw.length >= 16) score++;
    if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score++;
    if (/\d/.test(pw)) score++; if (/[^A-Za-z0-9]/.test(pw)) score++;
    if (/^(.)\1+$/.test(pw) || /^(password|12345678|qwerty)/i.test(pw)) score = Math.min(score, 1);
    const levels = [["Very weak", "#a8261d"], ["Weak", "#b8501c"], ["Fair", "#b8851c"], ["Good", "#5a8f2e"], ["Strong", "#1d6b45"], ["Excellent", "#1d6b45"]];
    const i = Math.min(Math.max(score - 1, 0), 5);
    return { pct: pw ? Math.max(12, (i + 1) * 16.6) : 0, label: levels[i][0], color: levels[i][1] };
  }
  function generatePassphrase() {
    const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    const limit = 256 - (256 % alphabet.length);
    const out = [];
    while (out.length < 20) {
      const buf = new Uint8Array(32); crypto.getRandomValues(buf);
      for (const b of buf) { if (b < limit && out.length < 20) out.push(alphabet[b % alphabet.length]); }
    }
    return [out.slice(0, 5), out.slice(5, 10), out.slice(10, 15), out.slice(15, 20)].map((p) => p.join("")).join("-");
  }

  // ---------- dropzone
  function initDropzone(onChange) {
    const zone = $("#dropzone"), input = $("#file-input");
    if (!zone) return { get file() { return null; }, clear() {} };
    const state = { file: null };
    const empty = $(".dz-empty", zone), chosen = $(".dz-chosen", zone);
    function set(file) {
      state.file = file;
      empty.hidden = !!file; chosen.hidden = !file;
      if (file) { $(".dz-name", zone).textContent = file.name; $(".dz-size", zone).textContent = fmtBytes(file.size); }
      const err = $('[data-error-for="file"]'); if (err) err.hidden = true;
      if (onChange) onChange(file);
    }
    zone.addEventListener("click", (e) => { if (e.target.id !== "dz-clear") input.click(); });
    zone.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.click(); } });
    input.addEventListener("change", () => set(input.files[0] || null));
    $("#dz-clear").addEventListener("click", (e) => { e.stopPropagation(); input.value = ""; set(null); });
    ["dragenter", "dragover"].forEach((ev) => zone.addEventListener(ev, (e) => { e.preventDefault(); zone.classList.add("over"); }));
    ["dragleave", "drop"].forEach((ev) => zone.addEventListener(ev, (e) => { e.preventDefault(); zone.classList.remove("over"); }));
    zone.addEventListener("drop", (e) => { const f = e.dataTransfer.files[0]; if (f) { input.value = ""; set(f); } });
    return { get file() { return state.file; }, clear() { input.value = ""; set(null); } };
  }

  // XHR upload with progress. Resolves with {status, blob, headers}.
  function upload(url, formData, { onProgress, onUploaded, blob = false } = {}) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open("POST", url);
      xhr.setRequestHeader("X-CSRF-Token", csrf());
      xhr.responseType = blob ? "blob" : "json";
      xhr.upload.onprogress = (e) => { if (e.lengthComputable && onProgress) onProgress(e.loaded / e.total); };
      xhr.upload.onload = () => onUploaded && onUploaded();
      xhr.onerror = () => reject(new Error("Network error. Check your connection and try again."));
      xhr.onload = () => resolve({ status: xhr.status, response: xhr.response, xhr });
      xhr.send(formData);
    });
  }
  function progressUI() {
    const wrap = $("#progress"), bar = wrap && $("span", wrap);
    return {
      start() { wrap.hidden = false; wrap.classList.remove("busy"); bar.style.width = "0%"; },
      set(p) { bar.style.width = Math.round(p * 100) + "%"; },
      busy() { wrap.classList.add("busy"); },
      stop() { wrap.hidden = true; wrap.classList.remove("busy"); },
    };
  }
  async function readBlobError(blob) {
    try { return JSON.parse(await blob.text()); } catch (_) { return { error: "Something went wrong." }; }
  }

  // ---------- pages
  const pages = {};

  pages.landing = () => {
    const body = $("#cc-body"), tag = $("#cc-tag");
    if (!body) return;
    const lines = body.dataset.lines.split("|");
    const hex = (n) => { const a = new Uint8Array(Math.ceil(n / 2)); crypto.getRandomValues(a); return Array.from(a, (b) => b.toString(16).padStart(2, "0")).join("").slice(0, n); };
    const sealed = () => lines.map((l) => hex(l.length)).join("\n");
    if (reduceMotion) { body.textContent = sealed(); body.classList.add("sealed"); tag.textContent = "sealed"; return; }
    let frame = 0; const total = 26;
    setTimeout(function tick() {
      frame++;
      const keep = Math.max(0, 1 - frame / total);
      body.textContent = lines.map((l) => Array.from(l, (c) => (c === " " || Math.random() < keep ? c : "0123456789abcdef"[Math.floor(Math.random() * 16)])).join("")).join("\n");
      if (frame < total) setTimeout(tick, 55);
      else { body.textContent = sealed(); body.classList.add("sealed"); tag.textContent = "sealed"; }
    }, 1400);
  };

  pages.encrypt = () => {
    const form = $("#encrypt-form"), btn = $("#submit-btn"), prog = progressUI();
    const dz = initDropzone();
    form.addEventListener("submit", async (e) => {
      e.preventDefault(); clearErrors(form);
      if (!dz.file) return showFieldError(form, "file", "Choose a file to encrypt.");
      const pw = form.elements.password.value, cf = form.elements.confirm_password.value;
      if (pw.length < 8) return showFieldError(form, "password", "Use at least 8 characters.");
      if (pw !== cf) return showFieldError(form, "confirm_password", "The two passwords do not match.");
      const fd = new FormData();
      fd.append("file", dz.file); fd.append("password", pw); fd.append("confirm_password", cf); fd.append("label", form.elements.label.value);
      btn.disabled = true; btn.textContent = "Encrypting…"; prog.start();
      try {
        const { status, response } = await upload("/api/encrypt", fd, { onProgress: prog.set, onUploaded: prog.busy });
        if (status === 401) { location.href = "/login"; return; }
        if (status !== 201) {
          const msg = (response && response.error) || "Encryption failed.";
          if (response && response.field && form.elements[response.field]) showFieldError(form, response.field, msg);
          toast(msg, "error"); return;
        }
        const f = response.file;
        $("#result-name").textContent = `${f.name} → ${fmtBytes(f.encrypted_size)} sealed file`;
        $("#result-hash").textContent = f.sha256;
        $("#result-download").href = `/api/files/${f.id}/download`;
        $("#result").hidden = false;
        toast("File encrypted and saved to your vault.", "success");
        dz.clear(); form.reset(); $$("[data-meter-for] span").forEach((s) => (s.style.width = "0"));
      } catch (err) { toast(err.message, "error"); }
      finally { btn.disabled = false; btn.textContent = "Encrypt and save to vault"; prog.stop(); }
    });
  };

  pages.decrypt = () => {
    const form = $("#decrypt-form"), btn = $("#submit-btn"), prog = progressUI();
    const dz = initDropzone();
    form.addEventListener("submit", async (e) => {
      e.preventDefault(); clearErrors(form);
      if (!dz.file) return showFieldError(form, "file", "Choose a .cvault file.");
      if (!form.elements.password.value) return showFieldError(form, "password", "Enter the encryption password.");
      const fd = new FormData(); fd.append("file", dz.file); fd.append("password", form.elements.password.value);
      btn.disabled = true; btn.textContent = "Decrypting…"; prog.start();
      try {
        const { status, response, xhr } = await upload("/api/decrypt", fd, { onProgress: prog.set, onUploaded: prog.busy, blob: true });
        if (status === 200) {
          const name = xhr.getResponseHeader("X-Original-Filename") || "decrypted-file";
          saveBlob(response, name);
          toast(`Decrypted ${name}. Your download has started.`, "success");
          dz.clear(); form.reset();
        } else {
          const data = await readBlobError(response);
          if (data.field && form.elements[data.field] || data.field === "file") showFieldError(form, data.field, data.error);
          toast(data.error || "Decryption failed.", "error");
        }
      } catch (err) { toast(err.message, "error"); }
      finally { btn.disabled = false; btn.textContent = "Decrypt and download"; prog.stop(); }
    });
  };

  pages.vault = () => {
    const list = $("#file-list"), pager = $("#pager"), search = $("#search"), sort = $("#sort");
    const state = { page: 1, q: "", sort: "newest" };
    const dDecrypt = $("#dlg-decrypt"), dLabel = $("#dlg-label"), dDelete = $("#dlg-delete");
    let current = null;

    async function load() {
      try {
        const qs = new URLSearchParams({ q: state.q, sort: state.sort, page: state.page });
        const data = await apiJson("/api/files?" + qs);
        render(data);
      } catch (err) { if (err.message !== "auth") { list.replaceChildren(h("p", { class: "empty" }, "Could not load your files. " + err.message)); } }
    }
    function render(data) {
      state.page = data.page;
      if (!data.items.length) {
        list.replaceChildren(h("p", { class: "empty" }, state.q ? "No files match your search." : "Your vault is empty. Encrypt a file and it will appear here."));
      } else {
        list.replaceChildren(...data.items.map(card));
      }
      pager.hidden = data.pages <= 1;
      $("#page-info").textContent = `Page ${data.page} of ${data.pages}`;
      $("#prev").disabled = data.page <= 1; $("#next").disabled = data.page >= data.pages;
    }
    function card(f) {
      const badge = h("span", { class: "badge", id: "badge-" + f.id }, "Not verified");
      return h("article", { class: "file-item" },
        h("div", {},
          h("h3", {}, f.name),
          h("div", { class: "file-meta" },
            h("span", {}, f.label || "No label"), h("span", {}, `${fmtBytes(f.original_size)} original`),
            h("span", {}, `${fmtBytes(f.encrypted_size)} sealed`), h("span", {}, fmtTime(f.created_at)),
            h("span", {}, `${f.downloads} download${f.downloads === 1 ? "" : "s"}`), badge),
          h("div", { class: "file-hash" }, "SHA-256 " + f.sha256)),
        h("div", { class: "file-actions" },
          h("a", { class: "btn btn-quiet btn-sm", href: `/api/files/${f.id}/download` }, "Download .cvault"),
          h("button", { class: "btn btn-primary btn-sm", onclick: () => openDecrypt(f) }, "Decrypt"),
          h("button", { class: "btn btn-quiet btn-sm", onclick: (e) => verify(f, e.target) }, "Verify"),
          h("button", { class: "btn btn-quiet btn-sm", onclick: () => openLabel(f) }, "Label"),
          h("button", { class: "btn btn-quiet btn-sm", onclick: () => openDelete(f) }, "Delete")));
    }

    async function verify(f, btn) {
      btn.disabled = true;
      try {
        const r = await apiJson(`/api/files/${f.id}/verify`, { method: "POST" });
        const b = $("#badge-" + f.id);
        b.textContent = r.ok ? "Integrity OK" : "Modified or missing"; b.className = "badge " + (r.ok ? "ok" : "bad");
        toast(r.ok ? "The stored file matches its checksum." : "Warning: the stored file does not match its checksum.", r.ok ? "success" : "error");
      } catch (err) { toast(err.message, "error"); } finally { btn.disabled = false; }
    }

    function openDecrypt(f) { current = f; $("#dd-name").textContent = f.name; $("#dd-password").value = ""; $("#dd-error").hidden = true; dDecrypt.showModal(); $("#dd-password").focus(); }
    $("#dd-go").addEventListener("click", async (e) => {
      e.preventDefault();
      const pw = $("#dd-password").value, err = $("#dd-error");
      if (!pw) { err.textContent = "Enter the encryption password."; err.hidden = false; return; }
      const btn = e.target; btn.disabled = true; btn.textContent = "Decrypting…";
      try {
        const res = await api(`/api/files/${current.id}/decrypt`, { method: "POST", body: { password: pw } });
        if (res.ok) {
          saveBlob(await res.blob(), res.headers.get("X-Original-Filename") || current.name);
          dDecrypt.close(); toast("Decrypted. Your download has started.", "success"); load();
        } else { const d = await res.json().catch(() => ({})); err.textContent = d.error || "Decryption failed."; err.hidden = false; }
      } catch (_) { err.textContent = "Network error. Try again."; err.hidden = false; }
      finally { btn.disabled = false; btn.textContent = "Decrypt and download"; }
    });

    function openLabel(f) { current = f; $("#dl-input").value = f.label; $("#dl-error").hidden = true; dLabel.showModal(); $("#dl-input").focus(); }
    $("#dl-go").addEventListener("click", async (e) => {
      e.preventDefault();
      try {
        await apiJson(`/api/files/${current.id}`, { method: "PATCH", body: { label: $("#dl-input").value } });
        dLabel.close(); toast("Label updated.", "success"); load();
      } catch (err) { const el = $("#dl-error"); el.textContent = err.message; el.hidden = false; }
    });

    function openDelete(f) { current = f; $("#dx-name").textContent = f.name; dDelete.showModal(); }
    $("#dx-go").addEventListener("click", async (e) => {
      e.preventDefault();
      try { await apiJson(`/api/files/${current.id}`, { method: "DELETE" }); dDelete.close(); toast("File deleted.", "success"); load(); }
      catch (err) { toast(err.message, "error"); }
    });

    let timer;
    search.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => { state.q = search.value.trim(); state.page = 1; load(); }, 250); });
    sort.addEventListener("change", () => { state.sort = sort.value; state.page = 1; load(); });
    $("#prev").addEventListener("click", () => { state.page--; load(); });
    $("#next").addEventListener("click", () => { state.page++; load(); });
    load();
  };

  pages.profile = () => {
    const pf = $("#profile-form"), pw = $("#password-form");
    pf.addEventListener("submit", async (e) => {
      e.preventDefault(); clearErrors(pf);
      try { const r = await apiJson("/api/profile", { method: "PATCH", body: { name: pf.elements.name.value } });
        toast("Profile saved.", "success"); const who = $(".who strong"); if (who) who.textContent = r.name; }
      catch (err) { showFieldError(pf, err.field || "name", err.message); toast(err.message, "error"); }
    });
    pw.addEventListener("submit", async (e) => {
      e.preventDefault(); clearErrors(pw);
      const body = { current_password: pw.elements.current_password.value, new_password: pw.elements.new_password.value, confirm_password: pw.elements.confirm_password.value };
      try { await apiJson("/api/profile/password", { method: "POST", body }); pw.reset(); toast("Password updated.", "success"); }
      catch (err) { if (err.field) showFieldError(pw, err.field, err.message); toast(err.message, "error"); }
    });
  };

  pages.admin = () => {
    async function act(promise, okMsg) {
      try { await promise; toast(okMsg, "success"); setTimeout(() => location.reload(), 600); }
      catch (err) { toast(err.message, "error"); }
    }
    document.addEventListener("click", (e) => {
      const t = e.target.closest("button"); if (!t) return;
      if (t.dataset.userToggle) act(apiJson(`/api/admin/users/${t.dataset.userToggle}`, { method: "PATCH", body: { is_active: t.dataset.active !== "1" } }), "User updated.");
      if (t.dataset.userRole) act(apiJson(`/api/admin/users/${t.dataset.userRole}`, { method: "PATCH", body: { role: t.dataset.role === "admin" ? "user" : "admin" } }), "Role updated.");
      if (t.dataset.userDelete && confirmDelete(t.dataset.email)) act(apiJson(`/api/admin/users/${t.dataset.userDelete}`, { method: "DELETE" }), "User deleted.");
    });
    function confirmDelete(email) { return window.confirm(`Delete ${email} and all of their encrypted files? This cannot be undone.`); }
  };

  document.addEventListener("DOMContentLoaded", () => {
    initChrome();
    const page = document.body.dataset.page;
    if (pages[page]) pages[page]();
  });
})();
