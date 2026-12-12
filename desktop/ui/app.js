"use strict";
// All data from analyzed samples is hostile. Everything is inserted with textContent, never innerHTML.

const $ = (id) => document.getElementById(id);
function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k != null) e.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return e;
}
function svg(tag, attrs, text) {
  const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
  if (text != null) e.textContent = text;
  return e;
}
const short = (s, n) => (s.length > n ? s.slice(0, n - 1) + "…" : s);
const fmtBytes = (n) => (n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : (n / 1048576).toFixed(1) + " MB");

let DISASM = {}, DIS_MEMBER = null, DATA = null, REPORT_MD = null, ACTIVE = "Overview";

function status(msg, err) {
  const s = $("status");
  s.hidden = !msg;
  s.textContent = msg || "";
  s.className = "status" + (err ? " err" : "");
}

async function detail(res) {
  try { return (await res.json()).detail || res.statusText; } catch { return res.statusText; }
}

const SESSIONS = [];
let CUR = -1, SIM = null, COMPARE = null;

function snapshot() {
  if (CUR >= 0 && SESSIONS[CUR]) Object.assign(SESSIONS[CUR], { DATA, REPORT_MD, ACTIVE, DISASM, DIS_MEMBER, SIM, COMPARE });
}

function show(i) {
  snapshot();
  CUR = i;
  const t = SESSIONS[i];
  ({ DATA, REPORT_MD, ACTIVE, DISASM, DIS_MEMBER, SIM, COMPARE } = t);
  $("result").hidden = false;
  drawSessions();
  render();
}

function closeSession(i) {
  SESSIONS.splice(i, 1);
  if (!SESSIONS.length) { CUR = -1; $("result").hidden = true; drawSessions(); return; }
  CUR = -1;
  show(Math.min(i, SESSIONS.length - 1));
}

function drawSessions() {
  const bar = $("sessions");
  bar.replaceChildren(...SESSIONS.map((t, i) => h("span", { class: "sess" + (i === CUR ? " on" : "") },
    h("button", { onclick: () => show(i), title: t.DATA.triage.hashes.sha256 }, t.name),
    h("button", { class: "x", "aria-label": "Close", onclick: () => closeSession(i) }, "×"))));
}

function localTime(t) {
  const d = new Date(/(Z|[+-]\d\d:?\d\d)$/.test(t) ? t : t + "Z");
  return isNaN(d) ? t : d.toLocaleString([], { dateStyle: "short", timeStyle: "short" });
}

function upload(file) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/files/upload");
    xhr.upload.onprogress = (e) => e.lengthComputable && status(`Uploading to quarantine… ${Math.round((100 * e.loaded) / e.total)}%`);
    xhr.onload = () => {
      let body = null;
      try { body = JSON.parse(xhr.responseText); } catch { /* not JSON */ }
      xhr.status === 201 ? resolve(body) : reject(new Error((body && body.detail) || `HTTP ${xhr.status}`));
    };
    xhr.onerror = () => reject(new Error("Request failed"));
    const fd = new FormData();
    fd.append("file", file);
    xhr.send(fd);
  });
}

async function openAnalysis(id, name) {
  status("Running static analysis… (large files can take a minute)");
  // WebKit drops requests that stay open ~1 minute, so a big file needs retries.
  // The server keeps working and answers 409 until the result is ready.
  let r = null;
  const until = Date.now() + 30 * 60 * 1000;
  while (Date.now() < until) {
    try { r = await fetch(`/api/analysis/${id}/results`); } catch { r = null; }
    if (r && r.status !== 409) break;
    await new Promise((ok) => setTimeout(ok, 3000));
  }
  if (!r) return status("Analysis is taking too long or the connection was lost.", true);
  if (!r.ok) return status(`Analysis failed: ${await detail(r)}`, true);
  const data = await r.json();
  const m = await fetch(`/api/reports/${id}?format=markdown`);
  snapshot();
  SESSIONS.push({ name: (name || data.filename).slice(0, 28), id, DATA: data, REPORT_MD: m.ok ? await m.text() : "", ACTIVE: "Overview", DISASM: {}, DIS_MEMBER: null, SIM: null, COMPARE: null });
  status("");
  show(SESSIONS.length - 1);
}

async function analyze(file) {
  try {
    status("Uploading to quarantine…");
    const meta = await upload(file);
    await openAnalysis(meta.analysis_id, file.name);
  } catch (e) {
    status(`Upload refused: ${e.message}`, true);
  }
}

const TABS = ["Overview", "Structure", "Imports", "Strings & IOCs", "Graph", "Disassembly", "Similar", "ATT&CK", "YARA", "Report"];

function render() {
  const nav = $("tabs");
  nav.replaceChildren(...TABS.map((t) => h("button", { class: t === ACTIVE ? "on" : "", onclick: () => { ACTIVE = t; render(); } }, t)));
  const p = $("panel");
  p.replaceChildren(...{ Overview, Structure, Imports, "Strings & IOCs": Strings, Graph, Disassembly, Similar, "ATT&CK": Mitre, YARA: Yara, Report }[ACTIVE]());
}

function kv(pairs) {
  return h("div", { class: "kv" }, pairs.flatMap(([k, v]) => [h("div", {}, k), h("div", { class: "mono" }, v ?? "not determined")]));
}
function table(head, rows) {
  return h("table", {}, h("tr", {}, head.map((c) => h("th", {}, c))), rows.map((r) => h("tr", {}, r.map((c) => h("td", {}, c)))));
}

function Disassembly() {
  const root = DATA.detected_type === "pe";
  const members = (DATA.graph.nodes || []).filter((n) => n.kind === "pe" && n.depth === 1 && n.label.includes("!"))
    .map((n) => n.label.slice(n.label.indexOf("!") + 1));
  if (!root && !members.length) return [h("div", { class: "note" }, "No PE file to disassemble in this sample.")];
  const picker = root ? [] : [h("div", { class: "note" }, "Choose a PE inside the archive:"),
    h("nav", { class: "tabs" }, members.map((m) => h("button", { class: m === DIS_MEMBER ? "on" : "", onclick: () => { DIS_MEMBER = m; render(); } }, m)))];
  if (!root && !DIS_MEMBER) return picker;
  const key = root ? "" : DIS_MEMBER;
  const d = DISASM[key];
  if (d === undefined) {
    const store = DISASM;
    store[key] = null;
    const q = root ? "" : `?member=${encodeURIComponent(DIS_MEMBER)}`;
    fetch(`/api/analysis/${SESSIONS[CUR].id}/disasm${q}`)
      .then(async (r) => { store[key] = r.ok ? await r.json() : { error: await detail(r) }; if (ACTIVE === "Disassembly" && DISASM === store) render(); })
      .catch(() => { store[key] = { error: "Request failed" }; if (ACTIVE === "Disassembly" && DISASM === store) render(); });
  }
  if (!d) return [...picker, h("div", { class: "note" }, "Disassembling…")];
  if (d.error) return [...picker, h("div", { class: "note" }, `Not available: ${d.error}`)];
  if (!d.supported) return [...picker, h("div", { class: "note" }, d.reason)];
  return [...picker,
    h("div", { class: "note" }, `${d.arch}, entry RVA ${d.entry_rva}, image base ${d.image_base}. ${d.note}${d.truncated ? " Listing truncated." : ""}`),
    d.calls.length ? kv([["Imported calls near entry", d.calls.join(", ")]]) : null,
    table(["Address", "Bytes", "Instruction", "Note"], d.instructions.map((i) => [i.address, i.bytes, `${i.mnemonic} ${i.operands}`.trim(), i.note || ""]))].filter(Boolean);
}

function Similar() {
  const id = SESSIONS[CUR].id;
  if (SIM === null) {
    SIM = false;
    const mine = SESSIONS[CUR];
    const done = (j) => { mine.SIM = j; if (SESSIONS[CUR] === mine) { SIM = j; if (ACTIVE === "Similar") render(); } };
    fetch(`/api/analysis/${id}/similar`).then((r) => r.json()).then(done).catch(() => done({ available: false, matches: [], note: "Request failed" }));
  }
  if (!SIM) return [h("div", { class: "note" }, "Checking history…")];
  if (SIM.disabled) return [h("div", { class: "note" }, "History is switched off, so nothing is remembered or compared. Turn on \"Remember analyses\" at the top.")];
  if (!SIM.available) return [h("div", { class: "note" }, SIM.note)];
  const out = [h("div", { class: "note" }, `${SIM.note} Compared with ${SIM.history_size} earlier analysis(es).`)];
  if (!SIM.matches.length) out.push(h("div", {}, "No earlier analysis shares anything we track with this one. This does not mean it is new to the world, only to this computer."));
  SIM.matches.forEach((m) => out.push(h("h3", {}, `${m.filename || "unknown"} (${(m.analyzed_at || "").slice(0, 10)})`),
    h("ul", {}, m.reasons.map((r) => h("li", {}, r.detail))),
    h("div", { class: "row" },
      h("button", { class: "ghost", onclick: async () => { COMPARE = { with: m.filename, ...(await (await fetch(`/api/compare/${id}/${m.analysis_id}`)).json()) }; SESSIONS[CUR].COMPARE = COMPARE; render(); } }, "Compare details"),
      h("button", { class: "ghost", onclick: () => openAnalysis(m.analysis_id, m.filename) }, "Open it"))));
  if (COMPARE) {
    out.push(h("h3", {}, `Comparison with ${COMPARE.with || "earlier analysis"}`),
      kv([["Imports only here", COMPARE.imports.only_a], ["Imports only there", COMPARE.imports.only_b], ["Imports shared", COMPARE.imports.shared],
          ["Shared network indicators", COMPARE.network.shared.join(", ") || "none"],
          ["Only here", COMPARE.network.only_a.join(", ") || "none"], ["Only there", COMPARE.network.only_b.join(", ") || "none"]]));
  }
  return out;
}

function Overview() {
  const t = DATA.triage, pk = DATA.packing;
  return [
    h("h3", {}, "Sample"),
    kv([["Name", DATA.filename], ["Type", t.file_type.description], ["Size", fmtBytes(t.size_bytes)],
        ["MD5", t.hashes.md5], ["SHA-1", t.hashes.sha1], ["SHA-256", t.hashes.sha256], ["Analyzed", DATA.analyzed_at]]),
    h("h3", {}, "Packing and entropy"),
    kv([["Overall entropy", String(pk.overall_entropy)], ["Assessment", pk.assessment]]),
    h("h3", {}, "Risk"),
    h("div", {}, DATA.risk.score === null ? "No score. " + DATA.risk.reason : String(DATA.risk.score)),
    h("div", { class: "note" }, `Heuristic hits: ${DATA.risk.terms.heuristic_hits.strong} strong, ${DATA.risk.terms.heuristic_hits.weak} weak. Findings are indicators, not a verdict.`),
    h("h3", {}, "Coverage"),
    table(["Step", "Status"], Object.entries(DATA.coverage)),
    h("h3", {}, "Limitations"),
    h("ul", {}, DATA.limitations.map((l) => h("li", {}, l))),
  ];
}

function Structure() {
  const s = DATA.structure, a = DATA.archive;
  if (a) {
    return [h("h3", {}, "ZIP container"),
      kv([["Entries", String(a.entry_count)], ["Uncompressed", fmtBytes(a.total_uncompressed_bytes || 0)], ["Compression ratio", String(a.compression_ratio)], ["Parse error", a.parse_error]]),
      h("h3", {}, "Indicators"), a.indicators.length ? table(["Type", "Detail"], a.indicators.map((i) => [i.type, i.detail])) : h("div", {}, "none"),
      h("h3", {}, "Members"), table(["Name", "Size", "Encrypted"], a.entries.map((e) => [e.name, fmtBytes(e.size), String(e.encrypted)]))];
  }
  if (!s) return [h("div", {}, "No PE structure available for this file.")];
  if (s.parse_error) return [h("div", { class: "status err" }, "PE parse error: " + s.parse_error)];
  return [h("h3", {}, "PE header"),
    kv([["Bits", String(s.bits)], ["Machine", s.machine], ["DLL", String(s.is_dll)], ["Subsystem", s.subsystem], ["Entry point RVA", s.entry_point_rva],
        ["Image base", s.image_base], ["Timestamp (UTC)", s.timestamp_utc], ["Sections", String(s.number_of_sections)]]),
    h("div", { class: "note" }, "The compile timestamp is attacker-controlled: informational only."),
    h("h3", {}, "Sections"),
    table(["Name", "VA", "Virt size", "Raw size", "Entropy", "Flags"],
      s.sections.map((x) => [x.name, x.virtual_address, String(x.virtual_size), String(x.raw_size), String(x.entropy),
        [x.executable ? "X " : "", x.writable ? "W " : "", x.high_entropy ? "high-entropy " : "", x.packer_name_match ? "UPX-name" : ""].join("")]))];
}

function Imports() {
  const out = [h("h3", {}, "Suspicious API indicators")];
  out.push(DATA.import_indicators.length
    ? table(["DLL", "Function", "Category", "Why it matters"], DATA.import_indicators.map((i) => [i.dll, i.function, i.category, i.note]))
    : h("div", {}, "none"));
  out.push(h("h3", {}, "All imports"));
  if (DATA.imports.length) { const t = table(["DLL", "Functions"], DATA.imports.map((i) => [i.dll, i.functions.join(", ")])); t.className = "dll"; out.push(t); } else out.push(h("div", {}, "none"));
  if (DATA.exports.length) out.push(h("h3", {}, "Exports"), h("div", { class: "mono" }, DATA.exports.join(", ")));
  return out;
}

function Strings() {
  const i = DATA.iocs;
  const list = (name, arr) => [h("h3", {}, `${name} (${arr.length})`), arr.length ? h("pre", {}, arr.join("\n")) : h("div", {}, "none")];
  return [...list("URLs", i.urls), ...list("IPv4", i.ipv4), ...list("Emails", i.emails), ...list("Registry keys", i.registry_keys), ...list("File paths", i.file_paths),
    h("h3", {}, `ASCII strings (${DATA.strings.ascii.length}${DATA.strings.truncated ? ", truncated" : ""})`), h("pre", {}, DATA.strings.ascii.slice(0, 400).join("\n")),
    h("h3", {}, `UTF-16 strings (${DATA.strings.utf16.length})`), h("pre", {}, DATA.strings.utf16.slice(0, 200).join("\n"))];
}

const KIND_COLOR = { pe: "#3b9cff", zip: "#f0b44c", file: "#8a96ad", url: "#ff5470", ip: "#ff5470" };

function Graph() {
  const g = DATA.graph;
  const maxDepth = Math.max(0, ...g.nodes.filter((n) => n.depth != null).map((n) => n.depth));
  const colOf = (n) => (n.depth == null ? maxDepth + 1 : n.depth);
  const cols = {};
  g.nodes.forEach((n) => (cols[colOf(n)] = cols[colOf(n)] || []).push(n));
  const pos = {};
  let maxRows = 1;
  for (const [c, arr] of Object.entries(cols)) {
    maxRows = Math.max(maxRows, arr.length);
    arr.forEach((n, r) => (pos[n.id] = { x: 130 + Number(c) * 300, y: 50 + r * 64 }));
  }
  const W = 130 + (maxDepth + 1) * 300 + 360, H = 100 + maxRows * 64;
  const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img" });
  g.edges.forEach((e) => {
    const a = pos[e.source], b = pos[e.target];
    if (!a || !b) return;
    const color = e.type === "NETWORK_BEACON_TO" ? "#ff5470" : e.type === "LOADED_BY" ? "#4cd7a0" : "#4aa8ff";
    const mx = (a.x + b.x) / 2;
    const path = svg("path", { d: `M${a.x} ${a.y} C${mx} ${a.y} ${mx} ${b.y} ${b.x} ${b.y}`, fill: "none", stroke: color, "stroke-width": 2, opacity: 0.8 });
    path.append(svg("title", {}, e.type));
    root.append(path);
  });
  g.nodes.forEach((n) => {
    const p = pos[n.id];
    const c = svg("circle", { cx: p.x, cy: p.y, r: 14, fill: KIND_COLOR[n.kind] || "#8a96ad" });
    c.append(svg("title", {}, `${n.kind}: ${n.label}`));
    root.append(c, svg("text", { x: p.x + 20, y: p.y + 4, fill: "#dce8ff", "font-size": 12, stroke: "#050e1f", "stroke-width": 5, "paint-order": "stroke", "stroke-linejoin": "round" }, short(n.label, 40)));
  });
  const legend = h("div", { class: "legend" },
    [["pe", "PE"], ["zip", "ZIP"], ["file", "other file"], ["url", "URL / IP"]].map(([k, t]) => h("span", {}, h("i", { class: "dot", style: `background:${KIND_COLOR[k]}` }), t)),
    h("span", {}, "blue edge: EXTRACTED_BY (found inside)"), h("span", {}, "green: LOADED_BY"), h("span", {}, "red: NETWORK_BEACON_TO"));
  return [h("div", { class: "note" }, `${g.nodes.length} nodes, ${g.edges.length} edges. Limits: depth ${g.limits.max_depth}, ${g.limits.max_nodes} nodes. ${g.risk_propagation}.`),
    legend, root,
    ...(g.truncated.length ? [h("h3", {}, "Skipped or truncated"), table(["Reason", "Detail"], g.truncated.map((t) => [t.reason, t.detail]))] : [])];
}

function Mitre() {
  const out = [h("h3", {}, "ATT&CK techniques (from imports and strings)")];
  out.push(DATA.mitre.length ? table(["ID", "Technique", "Rules", "Evidence"], DATA.mitre.map((m) => [m.technique_id, m.name, m.rules.join(", "), String(m.evidence_count)])) : h("div", {}, "none"));
  out.push(h("div", { class: "note" }, "Indicators only: the API names suggest a capability, they do not prove the behavior ran."));
  out.push(h("h3", {}, "Heuristic rule hits"));
  out.push(DATA.heuristics.length
    ? table(["Rule", "Strength", "Techniques", "Evidence"], DATA.heuristics.map((x) => [x.rule_id + " " + x.name, h("span", { class: "tag " + x.strength }, x.strength), x.techniques.join(", "), x.evidence.map((e) => `${e.artifact}: ${e.detail}`).join("; ")]))
    : h("div", {}, "none"));
  return out;
}

function saver(name, text) {
  return h("button", { class: "ghost", onclick: async () => {
    if (window.pywebview && window.pywebview.api) {
      const r = await window.pywebview.api.save_text(name, text);
      status(r.saved ? "Saved to " + r.path : "");
    } else {
      // Browser mode (no native window): fall back to a normal download.
      const a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
      a.download = name;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 5000);
      status("Downloaded " + name);
    }
  } }, "Save…");
}

function Yara() {
  const out = [h("div", { class: "note" }, DATA.yara.note)];
  if (!DATA.yara.rules.length) out.push(h("div", {}, "No rule generated: no usable strings or imports."));
  DATA.yara.rules.forEach((r) => out.push(h("h3", {}, r.artifact), h("div", { class: "row" }, saver(`${r.sha256.slice(0, 12)}.yar`, r.rule)), h("pre", {}, r.rule)));
  return out;
}

function Report() {
  return [h("div", { class: "row" }, saver(`mamzo_report_${DATA.triage.hashes.sha256.slice(0, 12)}.md`, REPORT_MD),
          saver(`mamzo_result_${DATA.triage.hashes.sha256.slice(0, 12)}.json`, JSON.stringify(DATA, null, 2))),
    h("pre", {}, REPORT_MD || "report unavailable")];
}

const drop = $("drop"), input = $("file");
$("pick").addEventListener("click", () => input.click());
input.addEventListener("change", () => input.files[0] && analyze(input.files[0]));
["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
drop.addEventListener("drop", (e) => { const f = e.dataTransfer.files[0]; if (f) analyze(f); });
window.addEventListener("dragover", (e) => e.preventDefault());
window.addEventListener("drop", (e) => e.preventDefault());

async function showHistory() {
  const rows = await (await fetch("/api/history")).json();
  const box = $("history");
  box.hidden = !box.hidden;
  if (box.hidden) return;
  box.replaceChildren(rows.length ? table(["File", "Type", "Size", "When", ""], rows.map((r) => [r.filename, r.detected_type, `${(r.size_bytes / 1048576).toFixed(1)} MB`, localTime(r.created_at),
    h("button", { class: "ghost", onclick: () => { box.hidden = true; openAnalysis(r.analysis_id, r.filename); } }, "Open")])) : h("div", { class: "note" }, "No analyses yet."));
}
$("hist").addEventListener("click", showHistory);
const mem = $("mem");
fetch("/api/settings").then((r) => r.json()).then((j) => { mem.checked = j.history_enabled; });
mem.addEventListener("change", async () => {
  await fetch("/api/settings", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ history_enabled: mem.checked }) });
  status(mem.checked ? "Remembering analyses on this computer." : "History is off: new analyses are not remembered and not compared.");
  setTimeout(() => status(""), 3000);
  SIM = null;
  if (ACTIVE === "Similar") render();
});
$("forget").addEventListener("click", async () => {
  const r = await (await fetch("/api/history/memory", { method: "DELETE" })).json();
  status(`Forgot ${r.cleared} remembered fingerprint(s). Analyses and reports are kept.`);
  setTimeout(() => status(""), 4000);
  SIM = null;
});
