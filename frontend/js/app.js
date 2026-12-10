/* ANNA AI frontend application logic (vanilla JS, no build step). */
"use strict";

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

const ICONS = {
  dashboard: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/></svg>',
  scanner: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/></svg>',
  ssl: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="4" y="10" width="16" height="10" rx="2"/><path d="M8 10V7a4 4 0 018 0v3"/></svg>',
  headers: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 6h16M4 12h16M4 18h10"/></svg>',
  dns: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.7 3.8 9S14.5 18.4 12 21c-2.5-2.6-3.8-5.7-3.8-9S9.5 5.6 12 3z"/></svg>',
  network: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="5" r="2"/><circle cx="5" cy="19" r="2"/><circle cx="19" cy="19" r="2"/><path d="M12 7v4m0 0l-5.5 6M12 11l5.5 6"/></svg>',
  vulnerabilities: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 3l9 16H3l9-16z"/><path d="M12 10v4m0 3v.5"/></svg>',
  assistant: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M21 12a8 8 0 01-8 8H4l2-3a8 8 0 1115-5z"/></svg>',
  reports: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M6 2h9l5 5v15H6z"/><path d="M14 2v6h6M9 13h6M9 17h6"/></svg>',
  history: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M3 12a9 9 0 109-9 9.7 9.7 0 00-7 3.3L3 8"/><path d="M3 3v5h5M12 7v5l3 3"/></svg>',
  lab: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M9 3h6M10 3v6l-5 9a2.4 2.4 0 002.1 3.5h9.8A2.4 2.4 0 0019 18l-5-9V3"/></svg>',
  monitoring: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M3 12h4l2.5-6 4 12L16 12h5"/></svg>',
  settings: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="3"/><path d="M19 12a7 7 0 00-.1-1.2l2-1.6-2-3.4-2.4 1a7 7 0 00-2-1.2L14 3h-4l-.5 2.6a7 7 0 00-2 1.2l-2.4-1-2 3.4 2 1.6a7 7 0 000 2.4l-2 1.6 2 3.4 2.4-1a7 7 0 002 1.2L10 21h4l.5-2.6a7 7 0 002-1.2l2.4 1 2-3.4-2-1.6c.06-.4.1-.8.1-1.2z"/></svg>',
  about: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="9"/><path d="M12 11v5m0-8v.5"/></svg>',
  docs: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 19.5A2.5 2.5 0 016.5 17H20V3H6.5A2.5 2.5 0 004 5.5v14z"/><path d="M4 19.5A2.5 2.5 0 006.5 22H20v-5"/></svg>',
  help: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="9"/><path d="M9.5 9.5A2.5 2.5 0 1112 12.5V14m0 3v.5"/></svg>',
};

const PAGES = [
  ["dashboard", "dashboard"], ["scanner", "scanner"], ["ssl", "ssl"], ["headers", "headers"],
  ["dns", "dns"], ["network", "network"], ["vulnerabilities", "vulnerabilities"],
  ["assistant", "assistant"], ["reports", "reports"], ["history", "history"],
  ["lab", "lab"], ["monitoring", "monitoring"], ["settings", "settings"],
  ["about", "about"], ["docs", "docs"], ["help", "help"],
];
const BOTTOM = ["dashboard", "scanner", "assistant", "history", "settings"];

let lang = localStorage.getItem("anna-lang") || "en";
let scansCache = [];

function t(key) { return (window.I18N[lang] && window.I18N[lang][key]) || window.I18N.en[key] || key; }

function applyI18n() {
  $$("[data-i18n]").forEach((el) => { el.textContent = t(el.dataset.i18n); });
  $$("#main-nav .nav-label").forEach((el) => { el.textContent = t(el.parentElement.dataset.page); });
  $$("#bottom-nav button span").forEach((el) => { el.textContent = t(el.parentElement.dataset.page); });
  $("#lang-select").value = lang;
  $("#setting-lang").value = lang;
}

function buildNav() {
  $("#main-nav").innerHTML = PAGES.map(([id]) =>
    `<button class="nav-item" data-page="${id}">${ICONS[id]}<span class="nav-label">${t(id)}</span></button>`).join("");
  $("#bottom-nav").innerHTML = BOTTOM.map((id) =>
    `<button data-page="${id}">${ICONS[id]}<span>${t(id)}</span></button>`).join("");
  $$("[data-page]").forEach((b) => b.addEventListener("click", () => goTo(b.dataset.page)));
}

function goTo(id) {
  $$(".page").forEach((p) => p.classList.add("hidden"));
  $("#page-" + id).classList.remove("hidden");
  $$("#main-nav .nav-item").forEach((b) => b.classList.toggle("active", b.dataset.page === id));
  $$("#bottom-nav button").forEach((b) => b.classList.toggle("active", b.dataset.page === id));
  $("#page-title").textContent = t(id);
  $("#sidebar").classList.remove("open");
  if (id === "dashboard") loadDashboard();
  if (id === "history") loadHistory();
  if (id === "vulnerabilities" || id === "reports") refreshScanSelects();
  if (id === "lab") loadLab();
  if (id === "monitoring") loadMonitoring();
  $("#content").focus({ preventScroll: true });
  window.scrollTo(0, 0);
}

async function api(path, options = {}) {
  const resp = await fetch(path, { headers: { "Content-Type": "application/json" }, ...options });
  let data = null;
  try { data = await resp.json(); } catch { /* file downloads etc. */ }
  if (!resp.ok) throw new Error((data && data.error) || `Request failed (${resp.status})`);
  return data;
}

function toast(msg, isErr = false) {
  const el = document.createElement("div");
  el.className = "toast" + (isErr ? " err" : "");
  el.textContent = msg;
  $("#toast-root").appendChild(el);
  setTimeout(() => el.remove(), 4500);
}

function confirmDialog(message) {
  return new Promise((resolve) => {
    const root = $("#confirm-root");
    root.innerHTML = `<div class="modal-backdrop"><div class="modal" role="alertdialog" aria-modal="true">
      <p>${escapeHtml(message)}</p>
      <div class="row"><button class="btn" id="cf-no">Cancel</button>
      <button class="btn btn-danger" id="cf-yes">Confirm</button></div></div></div>`;
    $("#cf-no").onclick = () => { root.innerHTML = ""; resolve(false); };
    $("#cf-yes").onclick = () => { root.innerHTML = ""; resolve(true); };
  });
}

function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function emptyState(msg) { return `<div class="empty">${escapeHtml(msg)}</div>`; }
function errorBox(err) { return `<div class="error-box">${escapeHtml(err.message || err)}</div>`; }
function sevBadge(s) { return `<span class="sev sev-${escapeHtml(s)}">${escapeHtml(s)}</span>`; }

function findingsHtml(findings) {
  if (!findings || !findings.length) return emptyState("No findings recorded for this scan.");
  return findings.map((f) => `
    <article class="finding">
      <h4>${sevBadge(f.severity)} ${escapeHtml(f.title)}</h4>
      <p><strong>ID:</strong> ${escapeHtml(f.finding_uid)} · <strong>Confidence:</strong> ${escapeHtml(f.confidence)} · <strong>Asset:</strong> ${escapeHtml(f.asset)}</p>
      <p>${escapeHtml(f.description)}</p>
      <p><strong>Evidence:</strong> ${escapeHtml(f.evidence)}</p>
      <p><strong>Impact:</strong> ${escapeHtml(f.business_impact)}</p>
      <p><strong>Recommended fix:</strong> ${escapeHtml(f.recommended_fix)}</p>
      ${f.references ? `<p><strong>Reference:</strong> <a href="${escapeHtml(f.references)}" target="_blank" rel="noopener">${escapeHtml(f.references)}</a></p>` : ""}
      <p class="muted">Detected: ${escapeHtml(f.discovered_at)} · Method: ${escapeHtml(f.detection_method)} · Status: ${escapeHtml(f.verification_status)}</p>
    </article>`).join("");
}

function scanSummaryHtml(scan) {
  const risk = scan.risk_summary || {};
  const counts = risk.counts || {};
  return `<div class="ok-box">Scan #${scan.id} completed — overall risk: <strong>${escapeHtml(risk.overall_risk || "n/a")}</strong>
    (Critical ${counts.Critical || 0}, High ${counts.High || 0}, Medium ${counts.Medium || 0}, Low ${counts.Low || 0}, Informational ${counts.Informational || 0})</div>
    ${findingsHtml(scan.findings)}`;
}

/* ---------------------------------------------------------- dashboard */
async function loadDashboard() {
  const box = $("#dash-cards");
  try {
    const d = await api("/api/dashboard");
    const stats = [
      [t("total_scans"), d.total_scans, ""], [t("websites"), d.websites_assessed, ""],
      [t("issues"), d.total_findings, ""], [t("critical"), d.critical, "crit"],
      [t("high"), d.high, "high"], [t("medium"), d.medium, "med"],
      [t("low"), d.low, "low"], [t("informational"), d.informational, "info"],
    ];
    box.innerHTML = stats.map(([l, n, c]) => `<div class="stat ${c}"><div class="num">${n}</div><div class="lbl">${escapeHtml(l)}</div></div>`).join("");
    const total = Math.max(1, d.critical + d.high + d.medium + d.low + d.informational);
    const bars = [["Critical", d.critical, "#ef4444"], ["High", d.high, "#f97316"], ["Medium", d.medium, "#f59e0b"], ["Low", d.low, "#38bdf8"], ["Informational", d.informational, "#9aa7c2"]];
    $("#risk-chart").innerHTML = d.total_findings === 0 ? emptyState(t("no_data")) :
      bars.map(([l, n, col]) => `<div class="bar-row"><span style="width:96px">${l}</span><div class="bar-track"><div class="bar" style="width:${(n / total) * 100}%;background:${col}"></div></div><span>${n}</span></div>`).join("");
    $("#recent-activity").innerHTML = d.recent_scans.length ? `<table><thead><tr><th>#</th><th>Target</th><th>Status</th><th>Findings</th><th>Started</th></tr></thead><tbody>
      ${d.recent_scans.map((s) => `<tr><td>${s.id}</td><td>${escapeHtml(s.target_url)}</td><td>${escapeHtml(s.status)}</td><td>${s.findings_count}</td><td>${escapeHtml(s.started_at)}</td></tr>`).join("")}
      </tbody></table>` : emptyState(t("no_data"));
  } catch (e) { box.innerHTML = errorBox(e); }
}

/* ------------------------------------------------------------ scanner */
$("#scan-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const out = $("#scan-result");
  if (!$("#scan-auth").checked || !$("#scan-scope").checked) {
    out.innerHTML = errorBox("Please confirm authorization and scope before scanning.");
    return;
  }
  $("#scan-progress").classList.remove("hidden");
  out.innerHTML = "";
  try {
    const scan = await api("/api/scans", {
      method: "POST",
      body: JSON.stringify({
        url: $("#scan-url").value, name: $("#scan-name").value,
        profile: $("#scan-profile").value, authorization_confirmed: true, scope_confirmed: true,
      }),
    });
    out.innerHTML = scanSummaryHtml(scan);
    toast("Scan completed.");
  } catch (e) { out.innerHTML = errorBox(e); }
  finally { $("#scan-progress").classList.add("hidden"); }
});

/* ---------------------------------------------------------------- ssl */
$("#ssl-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const out = $("#ssl-result");
  out.innerHTML = "Loading…";
  try {
    const r = await api("/api/ssl", { method: "POST", body: JSON.stringify({ host: $("#ssl-host").value }) });
    if (!r.valid) { out.innerHTML = errorBox(r.error || "Certificate is not valid."); return; }
    const issuer = Object.entries(r.issuer || {}).map(([k, v]) => `${k}=${v}`).join(", ");
    const subject = Object.entries(r.subject || {}).map(([k, v]) => `${k}=${v}`).join(", ");
    out.innerHTML = `<dl class="kv">
      <dt>Host</dt><dd>${escapeHtml(r.host)}</dd>
      <dt>Issuer</dt><dd>${escapeHtml(issuer)}</dd>
      <dt>Subject</dt><dd>${escapeHtml(subject)}</dd>
      <dt>Valid from</dt><dd>${escapeHtml(r.valid_from)}</dd>
      <dt>Valid to</dt><dd>${escapeHtml(r.valid_to)}</dd>
      <dt>Days remaining</dt><dd>${r.days_remaining}</dd>
      <dt>TLS version</dt><dd>${escapeHtml(r.tls_version || "")}</dd>
      <dt>Cipher</dt><dd>${escapeHtml(r.cipher || "")}</dd>
      <dt>Hostname match</dt><dd>${r.hostname_match ? "Yes" : "No"}</dd>
      <dt>SANs</dt><dd>${escapeHtml((r.subject_alt_names || []).join(", "))}</dd>
      <dt>Checked at</dt><dd>${escapeHtml(r.checked_at)}</dd></dl>
      <p class="muted">Remediation: keep the certificate renewed (automate with ACME), ensure the hostname is in the SAN list, and disable TLS 1.0/1.1. A valid certificate alone does not make a website secure.</p>`;
  } catch (e) { out.innerHTML = errorBox(e); }
});

/* ------------------------------------------------------------- headers */
$("#headers-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const out = $("#headers-result");
  out.innerHTML = "Loading…";
  try {
    const r = await api("/api/headers", { method: "POST", body: JSON.stringify({ url: $("#headers-url").value }) });
    out.innerHTML = `<p class="muted">${escapeHtml(r.final_url)} — HTTP ${r.status_code} — checked ${escapeHtml(r.checked_at)}</p>
      <table><thead><tr><th>Header</th><th>Status</th><th>Value / Recommendation</th></tr></thead><tbody>
      ${r.headers.map((h) => `<tr><td><strong>${escapeHtml(h.header)}</strong><br><span class="muted">${escapeHtml(h.why_it_matters)}</span></td>
        <td>${h.status === "present" ? '<span class="sev sev-Low">present</span>' : '<span class="sev sev-Medium">missing</span>'}</td>
        <td>${h.status === "present" ? escapeHtml(h.value || "") : `<em>${escapeHtml(h.risk_explanation)}</em><br><strong>Fix:</strong> ${escapeHtml(h.recommendation)}<br><a href="${escapeHtml(h.reference)}" target="_blank" rel="noopener">Reference</a>`}</td></tr>`).join("")}
      </tbody></table>
      <p class="muted">A missing header is a hardening gap — it is not automatically exploitable.</p>`;
  } catch (e) { out.innerHTML = errorBox(e); }
});

/* ----------------------------------------------------------------- dns */
$("#dns-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const out = $("#dns-result");
  out.innerHTML = "Loading…";
  try {
    const r = await api("/api/dns", { method: "POST", body: JSON.stringify({ host: $("#dns-domain").value }) });
    out.innerHTML = `<p class="muted">${escapeHtml(r.domain)} — checked ${escapeHtml(r.checked_at)}</p>
      ${r.records.length ? `<table><thead><tr><th>Type</th><th>Value</th><th>TTL</th></tr></thead><tbody>
        ${r.records.map((x) => `<tr><td>${escapeHtml(x.type)}</td><td>${escapeHtml(x.value)}</td><td>${x.ttl ?? ""}</td></tr>`).join("")}</tbody></table>` : emptyState("No records found.")}
      <dl class="kv"><dt>SPF</dt><dd>${escapeHtml(r.spf || "Not found")}</dd><dt>DMARC</dt><dd>${escapeHtml(r.dmarc || "Not found")}</dd>
      <dt>Resolved IPs</dt><dd>${escapeHtml((r.resolved_ips || []).join(", "))}</dd></dl>
      ${r.errors.length ? `<div class="error-box">${r.errors.map((x) => escapeHtml(x.type + ": " + x.error)).join("<br>")}</div>` : ""}`;
  } catch (e) { out.innerHTML = errorBox(e); }
});

/* -------------------------------------------------------------- network */
$("#network-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const out = $("#network-result");
  out.innerHTML = "Loading…";
  try {
    const domain = $("#network-domain").value.trim();
    const r = await api("/api/network/ip" + (domain ? `?domain=${encodeURIComponent(domain)}` : ""));
    out.innerHTML = `<pre class="output">${escapeHtml(JSON.stringify(r, null, 2))}</pre>`;
  } catch (e) { out.innerHTML = errorBox(e); }
});

/* -------------------------------------------------------- scans shared */
async function refreshScanSelects() {
  try {
    const data = await api("/api/scans");
    scansCache = data.scans || [];
    const opts = scansCache.length
      ? scansCache.map((s) => `<option value="${s.id}">#${s.id} — ${escapeHtml(s.target_url)} (${escapeHtml(s.status)})</option>`).join("")
      : `<option value="">No scans yet</option>`;
    $("#vuln-scan-select").innerHTML = opts;
    $("#report-scan-select").innerHTML = opts;
    if (scansCache.length) loadVulnScan();
  } catch (e) { toast(e.message, true); }
}
async function loadVulnScan() {
  const id = $("#vuln-scan-select").value;
  const out = $("#vuln-result");
  if (!id) { out.innerHTML = emptyState("Run a scan first — findings will appear here."); return; }
  try {
    const scan = await api(`/api/scans/${id}`);
    out.innerHTML = scanSummaryHtml(scan);
  } catch (e) { out.innerHTML = errorBox(e); }
}
$("#vuln-scan-select").addEventListener("change", loadVulnScan);

/* ------------------------------------------------------------- reports */
$$("[data-report]").forEach((b) => b.addEventListener("click", async () => {
  const id = $("#report-scan-select").value;
  const out = $("#report-result");
  if (!id) { out.innerHTML = errorBox("No scan selected. Run a scan first."); return; }
  try {
    const resp = await fetch(`/api/reports/${id}?format=${b.dataset.report}`, { method: "POST" });
    if (!resp.ok) { const d = await resp.json().catch(() => ({})); throw new Error(d.error || "Report failed"); }
    const blob = await resp.blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `anna-ai-report-scan-${id}.${b.dataset.report}`;
    a.click();
    URL.revokeObjectURL(a.href);
    out.innerHTML = `<div class="ok-box">Report downloaded (${b.dataset.report.toUpperCase()}).</div>`;
  } catch (e) { out.innerHTML = errorBox(e); }
}));

/* ------------------------------------------------------------- history */
async function loadHistory() {
  const q = $("#history-q").value.trim();
  const sev = $("#history-sev").value;
  const out = $("#history-result");
  try {
    const data = await api(`/api/history?q=${encodeURIComponent(q)}&severity=${encodeURIComponent(sev)}`);
    out.innerHTML = data.scans.length ? `<table><thead><tr><th>#</th><th>Target</th><th>Profile</th><th>Status</th><th>Findings</th><th>Risk</th><th>Started</th><th></th></tr></thead><tbody>
      ${data.scans.map((s) => `<tr><td>${s.id}</td><td>${escapeHtml(s.target_url)}</td><td>${escapeHtml(s.profile)}</td><td>${escapeHtml(s.status)}</td><td>${s.findings_count}</td><td>${escapeHtml((s.risk_summary || {}).overall_risk || "")}</td><td>${escapeHtml(s.started_at)}</td>
      <td><button class="btn" data-del="${s.id}">Delete</button></td></tr>`).join("")}</tbody></table>` : emptyState("No scans in history yet.");
    $$("[data-del]", out).forEach((b) => b.addEventListener("click", async () => {
      if (!(await confirmDialog("Delete this scan and its findings?"))) return;
      await api(`/api/scans/${b.dataset.del}`, { method: "DELETE" });
      toast("Scan deleted."); loadHistory();
    }));
  } catch (e) { out.innerHTML = errorBox(e); }
}
$("#history-search").addEventListener("click", loadHistory);
$("#history-clear").addEventListener("click", async () => {
  if (!(await confirmDialog("Clear ALL scan history? This cannot be undone."))) return;
  try {
    const data = await api("/api/scans");
    for (const s of data.scans) await api(`/api/scans/${s.id}`, { method: "DELETE" });
    toast("History cleared."); loadHistory(); loadDashboard();
  } catch (e) { toast(e.message, true); }
});

/* ------------------------------------------------------------ assistant */
$("#chat-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const input = $("#chat-input");
  const q = input.value.trim();
  if (!q) return;
  const log = $("#chat-log");
  log.insertAdjacentHTML("beforeend", `<div class="chat-msg user">${escapeHtml(q)}</div>`);
  input.value = "";
  try {
    const r = await api("/api/assistant", { method: "POST", body: JSON.stringify({ question: q, lang }) });
    if (r.error) {
      log.insertAdjacentHTML("beforeend", `<div class="chat-msg bot">${escapeHtml(r.error)}</div>`);
    } else {
      log.insertAdjacentHTML("beforeend", `<div class="chat-msg bot">${escapeHtml(r.answer)}<span class="src">${escapeHtml(r.label || "")}</span></div>`);
    }
  } catch (e) {
    log.insertAdjacentHTML("beforeend", `<div class="chat-msg bot">${escapeHtml(e.message)}</div>`);
  }
  log.scrollTop = log.scrollHeight;
});

/* ------------------------------------------------------------------ lab */
async function loadLab() {
  const out = $("#lab-result");
  try {
    const data = await api("/api/lab/examples");
    out.innerHTML = data.examples.map((ex) => `
      <article class="finding">
        <h4>${escapeHtml(ex.title)} <span class="sev sev-Informational">SIMULATED</span></h4>
        <p>${escapeHtml(ex.exercise || "")}</p>
        ${(ex.expected_learning || []).length ? `<p><strong>Expected learning:</strong></p><ul>${ex.expected_learning.map((x) => `<li>${escapeHtml(x)}</li>`).join("")}</ul>` : ""}
        ${ex.sample_records ? `<pre class="output">${escapeHtml(JSON.stringify(ex.sample_records, null, 2))}</pre>` : ""}
        ${ex.sample_finding ? `<pre class="output">${escapeHtml(JSON.stringify(ex.sample_finding, null, 2))}</pre>` : ""}
        ${ex.sample_response_headers ? `<pre class="output">${escapeHtml(JSON.stringify(ex.sample_response_headers, null, 2))}</pre>` : ""}
      </article>`).join("");
    const st = await api("/api/integrations/status");
    $("#integrations-status").innerHTML = `<table><thead><tr><th>Tool</th><th>Available</th><th>Mode</th></tr></thead><tbody>
      ${Object.entries(st).map(([k, v]) => `<tr><td>${escapeHtml(k)}</td><td>${v.installed ? "Yes" : "No"}</td><td>${escapeHtml(v.mode || v.note || "")}</td></tr>`).join("")}</tbody></table>`;
  } catch (e) { out.innerHTML = errorBox(e); }
}
$("#nmap-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const out = $("#nmap-result");
  if (!$("#nmap-auth").checked) { out.innerHTML = errorBox("Authorization confirmation is required."); return; }
  out.innerHTML = "Running guarded scan…";
  try {
    const r = await api("/api/integrations/nmap", { method: "POST", body: JSON.stringify({ target: $("#nmap-target").value, authorization_confirmed: true }) });
    out.innerHTML = r.status === "completed" ? `<pre class="output">${escapeHtml(r.output)}</pre>` : `<div class="notice">${escapeHtml(r.message || r.status)}</div>`;
  } catch (e) { out.innerHTML = errorBox(e); }
});
$("#zap-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const out = $("#zap-result");
  if (!$("#zap-auth").checked) { out.innerHTML = errorBox("Authorization confirmation is required."); return; }
  try {
    const r = await api("/api/integrations/zap", { method: "POST", body: JSON.stringify({ target: $("#zap-target").value, authorization_confirmed: true }) });
    out.innerHTML = `<div class="notice">${escapeHtml(r.message || r.status)}</div>`;
  } catch (e) { out.innerHTML = errorBox(e); }
});
$("#pcap-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const out = $("#pcap-result");
  const file = $("#pcap-file").files[0];
  if (!file) { out.innerHTML = errorBox("Choose a capture file first."); return; }
  const fd = new FormData();
  fd.append("file", file);
  out.innerHTML = "Analyzing…";
  try {
    const resp = await fetch("/api/integrations/wireshark/analyze", { method: "POST", body: fd });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || "Analysis failed");
    out.innerHTML = `<pre class="output">${escapeHtml(JSON.stringify(data, null, 2))}</pre>`;
  } catch (e) { out.innerHTML = errorBox(e); }
});
$("#msf-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const out = $("#msf-result");
  if (!$("#msf-auth").checked) { out.innerHTML = errorBox("Please confirm the lab-only understanding first."); return; }
  try {
    const r = await api("/api/integrations/metasploit/check", { method: "POST", body: JSON.stringify({ target: "lab", authorization_confirmed: true }) });
    out.innerHTML = `<div class="notice">${escapeHtml(r.message)}</div>
      <ol>${(r.defensive_verification_steps || []).map((s) => `<li>${escapeHtml(s)}</li>`).join("")}</ol>`;
  } catch (e) { out.innerHTML = errorBox(e); }
});

/* ------------------------------------------------------------ monitoring */
$("#mon-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  if (!$("#mon-auth").checked) { $("#mon-list").innerHTML = errorBox("Authorization confirmation is required."); return; }
  const checks = $$("input[name='mon-check']:checked").map((c) => c.value);
  try {
    await api("/api/monitoring", { method: "POST", body: JSON.stringify({ asset_url: $("#mon-url").value, checks, authorization_confirmed: true }) });
    toast("Monitoring job created."); loadMonitoring();
  } catch (e) { $("#mon-list").innerHTML = errorBox(e); }
});
async function loadMonitoring() {
  const out = $("#mon-list");
  try {
    const data = await api("/api/monitoring");
    out.innerHTML = data.jobs.length ? data.jobs.map((j) => `
      <article class="finding">
        <h4>#${j.id} — ${escapeHtml(j.asset_url)}</h4>
        <p>Status: <strong>${escapeHtml(j.status)}</strong> · Checks: ${escapeHtml((j.checks || []).join(", "))} · Last run: ${escapeHtml(j.last_run_at || "never")}</p>
        <div class="quick-actions">
          <button class="btn" data-run="${j.id}">Run check now</button>
          <button class="btn" data-toggle="${j.id}" data-status="${escapeHtml(j.status)}">${j.status === "active" ? "Pause" : "Resume"}</button>
          <button class="btn" data-hist="${j.id}">History</button>
        </div>
        <div id="mon-out-${j.id}"></div>
      </article>`).join("") : emptyState("No monitoring jobs yet. Checks are real and run on demand — not continuous.");
    $$("[data-run]", out).forEach((b) => b.addEventListener("click", async () => {
      const target = $(`#mon-out-${b.dataset.run}`);
      target.innerHTML = "Running real checks…";
      try {
        const r = await api(`/api/monitoring/${b.dataset.run}/run`, { method: "POST" });
        target.innerHTML = `<pre class="output">${escapeHtml(JSON.stringify(r, null, 2))}</pre>`;
        loadMonitoring();
      } catch (e) { target.innerHTML = errorBox(e); }
    }));
    $$("[data-toggle]", out).forEach((b) => b.addEventListener("click", async () => {
      const action = b.dataset.status === "active" ? "pause" : "resume";
      await api(`/api/monitoring/${b.dataset.toggle}/${action}`, { method: "POST" });
      loadMonitoring();
    }));
    $$("[data-hist]", out).forEach((b) => b.addEventListener("click", async () => {
      const target = $(`#mon-out-${b.dataset.hist}`);
      try {
        const h = await api(`/api/monitoring/${b.dataset.hist}/history`);
        target.innerHTML = h.results.length ? `<pre class="output">${escapeHtml(JSON.stringify(h.results.map((x) => x.results), null, 2))}</pre>` : emptyState("No runs yet.");
      } catch (e) { target.innerHTML = errorBox(e); }
    }));
  } catch (e) { out.innerHTML = errorBox(e); }
}

/* --------------------------------------------------------------- chrome */
$$("[data-goto]").forEach((b) => b.addEventListener("click", () => goTo(b.dataset.goto)));
$("#menu-btn").addEventListener("click", () => $("#sidebar").classList.toggle("open"));
$("#collapse-btn").addEventListener("click", () => $("#sidebar").classList.toggle("collapsed"));

function setTheme(theme) {
  document.documentElement.dataset.theme = theme;
  localStorage.setItem("anna-theme", theme);
  $("#setting-theme").value = theme;
}
$("#theme-btn").addEventListener("click", () =>
  setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark"));
$("#setting-theme").addEventListener("change", (e) => setTheme(e.target.value));

function setLang(l) {
  lang = l; localStorage.setItem("anna-lang", l);
  document.documentElement.lang = l === "hi" ? "hi" : "en";
  buildNav(); applyI18n();
  $$("#main-nav .nav-item").forEach((b) => b.classList.toggle("active", $("#page-" + b.dataset.page).classList.contains("hidden") === false));
}
$("#lang-select").addEventListener("change", (e) => setLang(e.target.value));
$("#setting-lang").addEventListener("change", (e) => setLang(e.target.value));

/* PWA */
let deferredInstall = null;
window.addEventListener("beforeinstallprompt", (e) => {
  e.preventDefault(); deferredInstall = e; $("#pwa-install").disabled = false;
});
$("#pwa-install").addEventListener("click", async () => {
  if (deferredInstall) { deferredInstall.prompt(); deferredInstall = null; }
});
if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("/static/sw.js").catch(() => {});
  navigator.serviceWorker.addEventListener("message", (e) => {
    if (e.data && e.data.type === "SW_UPDATE") toast("A new version of ANNA AI is available — reload to update.");
  });
}

/* init */
setTheme(localStorage.getItem("anna-theme") || "dark");
buildNav();
applyI18n();
goTo("dashboard");
