// No inline scripts (blocked by the Content-Security-Policy), so behaviour lives here.
document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("form[data-confirm]").forEach(f =>
    f.addEventListener("submit", e => { if (!confirm(f.dataset.confirm)) e.preventDefault(); }));

  document.querySelectorAll("[data-reveal]").forEach(b => b.addEventListener("click", () => {
    const i = b.parentElement.querySelector("input");
    if (i.type === "password") { i.type = "text"; i.value = i.dataset.current; b.textContent = "Hide"; }
    else { i.type = "password"; i.value = ""; b.textContent = "Show current"; }
  }));

  document.querySelectorAll("[data-generate]").forEach(b => b.addEventListener("click", () => {
    const abc = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    const r = crypto.getRandomValues(new Uint32Array(32));
    const i = b.parentElement.querySelector("input");
    i.type = "text"; i.value = Array.from(r, n => abc[n % abc.length]).join("");
  }));

  document.querySelectorAll("[data-autoscroll]").forEach(p => p.scrollTop = p.scrollHeight);

  // While a reload is pending, refresh once the radius container picks it up.
  const st = document.getElementById("status");
  if (st && st.querySelector(".pill.warn")) {
    const t = setInterval(async () => {
      try {
        const s = await (await fetch("/api/status", {credentials: "same-origin"})).json();
        if (!s.reload_pending) { clearInterval(t); location.reload(); }
      } catch (e) { clearInterval(t); }
    }, 2000);
  }
});

document.addEventListener("DOMContentLoaded", () => {
  const r = document.querySelector("[data-redirect]");
  if (r) setTimeout(() => { location.href = r.dataset.redirect; }, Number(r.dataset.delay || 8000));
  document.querySelectorAll("[data-copy]").forEach(b => b.addEventListener("click", async () => {
    await navigator.clipboard.writeText(document.getElementById(b.dataset.copy).textContent);
    b.textContent = "Copied";
  }));
});

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[data-copy-input]").forEach(b => b.addEventListener("click", async () => {
    const i = document.getElementById(b.dataset.copyInput);
    i.select(); await navigator.clipboard.writeText(i.value); b.textContent = "Copied";
  }));
  // Enrollment page: make the button for this device's OS the primary one.
  const form = document.getElementById("enroll-form"), wrong = document.getElementById("wrong-device");
  const ua = navigator.userAgent;
  const os = /Android/.test(ua) ? "android" : /iPhone|iPad/.test(ua) ? "iphone" : /Mac/.test(ua) ? "mac"
    : /Windows/.test(ua) ? "windows" : "";
  // iPads can report themselves as Macs, so those two count as the same family.
  const family = k => k === "iphone" ? "mac" : k;
  if (wrong && os) wrong.hidden = family(os) === family(wrong.dataset.expected);
  if (form && os) {
    form.querySelectorAll("[data-os]").forEach(b => {
      const mine = b.dataset.os === os;
      b.classList.toggle("secondary", !mine);
      if (mine) form.prepend(b);
    });
  }
});

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[data-confirm-click]").forEach(b =>
    b.addEventListener("click", e => { if (!confirm(b.dataset.confirmClick)) e.preventDefault(); }));
});

// Android setup page: warn before leaving, and show when the phone has joined the Wi-Fi.
document.addEventListener("DOMContentLoaded", () => {
  const page = document.querySelector("[data-keep-open]");
  if (!page) return;
  let connected = false;
  addEventListener("beforeunload", e => { if (!connected) e.preventDefault(); });
  const card = document.getElementById("enroll-status");
  if (!card) return;
  const box = card.querySelector("[data-status]"), started = Date.now();
  const check = async () => {
    try {
      const r = await fetch(card.dataset.url, {cache: "no-store"});
      if (r.ok) {
        const s = await r.json();
        if (s.state === "connected") {
          connected = true;
          box.className = "flash ok";
          box.textContent = "Connected. This phone now joins by itself. You can close this page.";
          card.querySelector("[data-hint]").hidden = true;
          return;
        }
        if (s.state === "rejected") { box.className = "flash error"; box.textContent = "Not connected yet. " + s.help; }
      }
    } catch (e) { /* the phone is switching networks: try again */ }
    if (Date.now() - started > 5 * 60000) card.querySelector("[data-hint]").hidden = false;
    if (Date.now() - started < 60 * 60000) setTimeout(check, 5000);
  };
  setTimeout(check, 5000);
});
