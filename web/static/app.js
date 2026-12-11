// Janus Web front end. Every value from a scan is text a scanned device chose,
// so it is only ever inserted with textContent, never as HTML.
"use strict";

const $ = (sel) => document.querySelector(sel);
const form = $("#scan-form");
let current = null;   // id of the scan on screen
let pollTimer = null;

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (key === "class") node.className = value;
    else node.setAttribute(key, value);
  }
  for (const child of children.flat()) {
    if (child == null || child === false) continue;
    node.append(child instanceof Node ? child : String(child));
  }
  return node;
}

async function api(path, body) {
  const options = body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  };
  const response = await fetch(path, options);
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
  return data;
}

// ---------- form ----------
function readForm() {
  const data = new FormData(form);
  return {
    target: data.get("target").trim(),
    profile: data.get("profile"),
    preset: data.get("preset"),
    ports: (data.get("ports") || "").trim(),
    timeout: Number(data.get("timeout") || 1000),
    sv: data.has("sv"), discover: data.has("discover"), adaptive: data.has("adaptive"),
    udp: data.has("udp"), banner: data.has("banner"),
  };
}

let profiles = {
  quick: "the 100 most common TCP ports, short adaptive waits",
  home: "skips hosts that are down, 100 common ports, what runs on them, only hosts with open ports",
  full: "all 65535 TCP ports of one host",
  udp: "the 20 most common UDP ports, replies decoded",
};

function syncForm() {
  const profile = form.elements.profile.value;
  const custom = profile === "custom";
  $("#custom-fields").hidden = !custom;
  for (const field of $("#custom-fields").querySelectorAll("input")) field.disabled = !custom;
  $("#profile-hint").hidden = custom;
  $("#profile-hint").textContent = custom ? "" : `${profiles[profile] || ""} (janus --profile ${profile})`;
  if (!custom) return;
  const udp = form.elements.udp.checked;
  form.elements.adaptive.disabled = udp;
  form.elements.discover.disabled = udp;
  if (udp) { form.elements.adaptive.checked = false; form.elements.discover.checked = false; }
  const top100 = form.querySelector('input[value="top100"]');
  top100.disabled = udp;
  if (udp && top100.checked) form.querySelector('input[value="top20"]').checked = true;
  $("#ports").hidden = form.elements.preset.value !== "custom";
}
form.addEventListener("change", syncForm);

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const payload = readForm();
  if (payload.udp && payload.preset === "top20") payload.preset = "udp20";
  showError("");
  if (!payload.target) return showError("Enter a target first.");
  try {
    const scan = await api("/api/scans", payload);
    show(scan);
    loadHistory();
  } catch (error) {
    showError(error.message);
  }
});

$("#stop-btn").addEventListener("click", async () => {
  if (current) await api(`/api/scans/${current}/stop`, {}).catch(() => {});
});

function showError(text) {
  const box = $("#form-error");
  box.textContent = text;
  box.hidden = !text;
}

// ---------- results ----------
function show(scan) {
  current = scan.id;
  clearTimeout(pollTimer);
  render(scan);
  if (scan.state === "running") pollTimer = setTimeout(() => refresh(scan.id), 700);
  else loadHistory();
}

async function refresh(id) {
  try {
    const scan = await api(`/api/scans/${id}`);
    if (id === current) show(scan);
  } catch (error) {
    showError(error.message);
  }
}

const STATUS_TEXT = { running: "Scanning", done: "Done", stopped: "Stopped", failed: "Failed" };

function render(scan) {
  const running = scan.state === "running";
  $("#scan-btn").disabled = running;
  $("#scan-btn").textContent = running ? "Scanning…" : "Scan";
  $("#stop-btn").hidden = !running;
  $("#empty").hidden = true;
  $("#report").hidden = false;

  const f = scan.form;
  $("#report-title").textContent = f.target;
  const portText = { top20: "top 20 ports", udp20: "top 20 UDP ports", top100: "top 100 ports",
    "well-known": "ports 1–1024", custom: `ports ${f.ports}` }[f.preset] || "";
  const flags = [f.udp ? "UDP" : "TCP", f.sv && "service detection", f.discover && "discovery", f.adaptive && "adaptive"]
    .filter(Boolean).join(" · ");
  $("#report-sub").textContent = f.profile && f.profile !== "custom"
    ? `profile ${f.profile} · ${scan.elapsed.toFixed(1)} s`
    : `${portText} · ${flags} · ${scan.elapsed.toFixed(1)} s`;

  const status = $("#status");
  status.className = `status status--${scan.state}`;
  status.textContent = STATUS_TEXT[scan.state] || scan.state;
  $("#json-btn").hidden = !scan.result;
  $("#json-btn").onclick = () => download(scan);

  const stats = $("#stats"), warnings = $("#warnings"), hosts = $("#hosts");
  stats.replaceChildren(); warnings.replaceChildren(); hosts.replaceChildren();
  if (scan.error) warnings.append(el("div", { class: "warning warning--bad" }, el("span", {}, scan.error)));
  if (!scan.result) {
    if (running) hosts.append(el("p", { class: "muted" }, "Janus is scanning… results appear when it finishes."));
    return;
  }

  const r = scan.result;
  const up = r.hosts.filter((h) => h.status !== "down");
  const open = up.reduce((n, h) => n + h.open_ports.length, 0);
  const lat = up.map((h) => h.latency_ms).filter((x) => typeof x === "number").sort((a, b) => a - b);
  const stat = (value, label) => el("div", { class: "stat" }, el("div", { class: "stat__value" }, value), el("div", { class: "stat__label" }, label));
  stats.append(
    stat(r.hosts_up ?? up.length, r.hosts_total > 1 ? `of ${r.hosts_total} hosts up` : "host up"),
    stat(open, "open ports"),
    stat(lat.length ? `${lat[Math.floor(lat.length / 2)].toFixed(2)} ms` : "–", "median latency"),
    stat(`${((r.duration_ms ?? scan.elapsed * 1000) / 1000).toFixed(1)} s`, "scan time"),
  );

  for (const w of collectWarnings(up)) warnings.append(w);

  const shown = up.filter((h) => h.open_ports.length || r.hosts.length === 1);
  if (!shown.length) hosts.append(el("p", { class: "muted" }, "No open ports found."));
  for (const h of shown) hosts.append(hostCard(h));
}

function collectWarnings(hosts) {
  const out = [];
  const add = (bad, where, text) => out.push(el("div", { class: `warning${bad ? " warning--bad" : ""}` },
    el("b", {}, where), el("span", {}, text)));
  const RISKY = { 21: "FTP sends logins in clear text", 23: "Telnet sends everything in clear text",
    445: "SMB file sharing is open", 3389: "Remote Desktop is open", 5900: "VNC remote screen is open",
    2375: "Docker API without TLS: full control of the machine", 5555: "Android debugging (ADB) is open",
    6379: "Redis is reachable", 27017: "MongoDB is reachable", 3306: "MySQL/MariaDB is reachable" };
  for (const h of hosts) {
    for (const p of h.open_ports) {
      const where = `${h.ip}:${p.port}`;
      const d = p.detected || {};
      const cert = d.certificate;
      if (cert && cert.expired) add(true, where, `certificate for ${cert.subject} expired on ${cert.not_after.slice(0, 10)}`);
      if (d.starttls && d.starttls.offered === false) add(true, where, `${d.service || p.service} offers no STARTTLS: logins travel in clear text`);
      if (d.tls_weak && d.tls_weak.length) add(true, where, `weak TLS: ${d.tls_weak.join("; ")}`);
      if (RISKY[p.port] && p.protocol === "tcp") add(false, where, RISKY[p.port]);
    }
  }
  return out;
}

function hostCard(h) {
  const meta = [h.target !== h.ip ? h.target : null, typeof h.latency_ms === "number" ? `${h.latency_ms.toFixed(2)} ms` : null,
    `${h.open_ports.length} open`].filter(Boolean).join(" · ");
  const card = el("article", { class: "host" },
    el("header", { class: "host__head" }, el("span", { class: "host__name" }, h.ip || h.target), el("span", { class: "host__meta" }, meta)));
  if (!h.open_ports.length) {
    card.append(el("p", { class: "host__none" }, "No open ports."));
    return card;
  }
  const rows = h.open_ports.map((p) => {
    const d = p.detected;
    const product = d ? [d.product, d.version].filter(Boolean).join(" ") : "";
    const version = el("div", { class: "version" }, product || (d && d.info) || "–");
    const details = [];
    if (product && d.info) details.push(el("div", { class: "detail" }, d.info));
    if (p.banner) details.push(el("div", { class: "detail" }, p.banner));
    const badges = [];
    if (d && d.certificate) {
      const c = d.certificate;
      details.push(el("div", { class: "detail" }, `cert: ${c.subject} · ${c.self_signed ? "self-signed" : `issuer ${c.issuer}`} · until ${c.not_after.slice(0, 10)} · ${c.key}`));
      if (c.names && c.names.length) details.push(el("div", { class: "detail" }, `names: ${c.names.join(", ")}`));
      badges.push(c.expired ? badge("bad", "expired") : c.not_yet_valid ? badge("warn", "not yet valid") : badge("good", "certificate valid"));
      if (c.self_signed) badges.push(badge("warn", "self-signed"));
    }
    if (d && d.tls_weak && d.tls_weak.length) {
      details.push(el("div", { class: "detail" }, `weak: ${d.tls_weak.join("; ")}`));
      badges.push(badge("bad", "weak TLS"));
    }
    if (d && d.starttls) {
      if (d.starttls.offered) { details.push(el("div", { class: "detail" }, `starttls: ${d.starttls.tls}`)); badges.push(badge("good", "STARTTLS")); }
      else badges.push(badge("bad", "no STARTTLS"));
    }
    const service = d && d.service ? d.service : p.service;
    return el("tr", {},
      el("td", {}, `${p.port}/${p.protocol}`),
      el("td", { class: "svc" }, service),
      el("td", {}, version, details, badges.length ? el("div", { class: "badges" }, badges) : null));
  });
  card.append(el("table", { class: "ports" },
    el("thead", {}, el("tr", {}, el("th", {}, "Port"), el("th", {}, "Service"), el("th", {}, "What runs there"))),
    el("tbody", {}, rows)));
  return card;
}

const badge = (kind, text) => el("span", { class: `badge badge--${kind}` }, text);

function download(scan) {
  const blob = new Blob([JSON.stringify(scan.result, null, 2)], { type: "application/json" });
  const link = el("a", { href: URL.createObjectURL(blob), download: `janus-${scan.form.target.replace(/[^\w.-]+/g, "_")}.json` });
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

// ---------- history ----------
async function loadHistory() {
  const list = $("#history");
  let scans;
  try { scans = await api("/api/scans"); } catch { return; }
  if (!scans.length) return;
  list.replaceChildren(...scans.map((s) => {
    const button = el("button", { type: "button", "aria-current": String(s.id === current) },
      el("span", {}, s.form.target), el("small", {}, `${STATUS_TEXT[s.state] || s.state} · ${new Date(s.started * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`));
    button.addEventListener("click", () => refresh(s.id));
    return el("li", {}, button);
  }));
}

api("/api/info").then((info) => {
  $("#version").textContent = info.version ? `v${info.version}` : "janus";
  if (info.profiles) { profiles = info.profiles; syncForm(); }
}).catch(() => {});
syncForm();
loadHistory();
