"use strict";
// All data from analyzed samples is hostile. Everything is inserted with textContent, never innerHTML.

const $ = (id) => document.getElementById(id);
// Names inside a sample can hold characters that turn the text around or start a new line. They are shown as codes, so they cannot fake a message or a file type.
const ODD = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200b\u200e\u200f\u2028-\u202e\u2060-\u2069\ufeff\ufff9-\ufffb]/g;
const code = (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0");
const vis = (s) => String(s).replace(/\r\n/g, "\n").replace(ODD, code);
const line = (s) => vis(String(s).replace(/\\(?=u[0-9a-f]{4})/g, "\\\\")).replace(/[\n\t]/g, code);  // a name that already holds such a code gets a second backslash
const RAW = new Map();  // shown name -> the real one, for requests to the server
const LONG = new Set(["rule", "log", "output", "note", "text_block"]);  // texts of MAMZO itself or of a program, where lines are wanted
function tame(o, key) {
  if (typeof o === "string") {
    if (LONG.has(key)) return o;
    const v = line(o);
    if (v !== o && RAW.size < 20000) RAW.set(v, o);
    return v;
  }
  if (Array.isArray(o)) return o.map((x) => tame(x, key));
  if (o && typeof o === "object") { const n = Object.create(null); for (const k of Object.keys(o)) n[k] = tame(o[k], k); return n; }
  return o;
}
const json = async (r) => tame(await r.json());
function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, typeof v === "string" && k !== "value" ? vis(v) : v);
  }
  for (const k of kids.flat()) if (k != null) e.append(k instanceof Node ? k : document.createTextNode(vis(k)));
  return e;
}
function svg(tag, attrs, text) {
  const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
  if (text != null) e.textContent = vis(text);
  return e;
}
const short = (s, n) => { const c = Array.from(s); return c.length > n ? c.slice(0, n - 1).join("") + "…" : s; };
const mid = (s, n) => { const c = Array.from(line(s)); return c.length > n ? c.slice(0, n - 11).join("") + "…" + c.slice(-10).join("") : c.join(""); };  // the end of a name says what kind of file it is
const cut = (all, n, what) => (all.length > n ? [h("div", { class: "note" }, `The first ${n} of ${all.length} ${what} are shown. Save JSON in the Report tab holds all of them.`)] : []);
const retry = (act) => h("button", { class: "ghost", onclick: act }, "Try again");
const NOTSAVED = "Not saved. Is the file open in another program, or the folder read-only?";
const NODEAD = "MAMZO does not answer. Is the program still open?";
const fmtBytes = (n) => (n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : (n / 1048576).toFixed(1) + " MB");

let DISASM = Object.create(null), DIS_MEMBER = null, DATA = null, REPORT_MD = null, ACTIVE = "Overview";

let PREFIX = "", FADE = 0;  // "File 3 of 55: name" during a batch; the timer that hides a short message
function status(msg, err, seconds) {
  const s = $("status");
  clearTimeout(FADE);
  if (seconds) FADE = setTimeout(() => status(""), seconds * 1000);
  s.hidden = !msg && !PREFIX;
  s.textContent = PREFIX + line(msg || "");
  s.className = "status" + (err ? " err" : "");
}

async function detail(res) {
  try { return (await json(res)).detail || res.statusText; } catch { return res.statusText; }
}

// One page is shown at a time: the open file, or a page of the program.
const PLACES = { start: "startbtn", batch: "batchbtn", history: "hist", services: "svc", model: "modelbtn", ai: "aibtn", manual: "manualbtn", inspectview: null, linkview: null, result: null };
let PAGE = "start";
function openPage(id) {
  PAGE = id;
  for (const [k, b] of Object.entries(PLACES)) {
    $(k).hidden = k !== id;
    if (b) { $(b).className = k === id ? "on" : ""; $(b).setAttribute("aria-current", k === id ? "page" : "false"); }
  }
  $("main").scrollTop = 0;
  drawSessions();
  drawTabs();
  if (id === "start") drawRecent();
}

const SESSIONS = [];
let CUR = -1, SIM = null, COMPARE = null, VT = null, HA = null;

function snapshot() {
  if (CUR >= 0 && SESSIONS[CUR]) Object.assign(SESSIONS[CUR], { DATA, REPORT_MD, ACTIVE, DISASM, DIS_MEMBER, SIM, COMPARE, VT, HA });
}

function show(i) {
  snapshot();
  CUR = i;
  const t = SESSIONS[i];
  ({ DATA, REPORT_MD, ACTIVE, DISASM, DIS_MEMBER, SIM, COMPARE, VT, HA } = t);
  render();
  openPage("result");
}

function closeSession(i) {
  if (i !== CUR && CUR >= 0) {  // closing another tab must not move the user
    snapshot();
    SESSIONS.splice(i, 1);
    if (i < CUR) CUR -= 1;
    return drawSessions();
  }
  SESSIONS.splice(i, 1);
  CUR = -1;
  if (!SESSIONS.length) return openPage(PAGE === "result" ? "start" : PAGE);
  const page = PAGE;
  show(Math.min(i, SESSIONS.length - 1));
  if (page !== "result") openPage(page);
}

function drawSessions() {
  const bar = $("sessions");
  bar.replaceChildren(...SESSIONS.map((t, i) => h("span", { class: "sess" + (i === CUR && PAGE === "result" ? " on" : "") },
    h("button", { onclick: () => show(i), title: `${t.full || t.name}\nSHA-256 ${t.DATA.triage.hashes.sha256}`, "aria-pressed": i === CUR && PAGE === "result" ? "true" : "false" }, t.name),
    h("button", { class: "x", "aria-label": `Close ${t.name}`, onclick: () => closeSession(i) }, "×"))));
}

function localTime(t) {
  const d = new Date(/(Z|[+-]\d\d:?\d\d)$/.test(t) ? t : t + "Z");
  return isNaN(d) ? t : d.toLocaleString([], { dateStyle: "short", timeStyle: "short" });
}

const isZip = async (file) => { try { return (await file.slice(0, 2).text()) === "PK"; } catch { return true; } };

async function upload(file, pwOverride) {
  const zip = await isZip(file);  // a password typed for a ZIP stays in the box while other files are opened
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/files/upload");
    xhr.upload.onprogress = (e) => e.lengthComputable && status(`Uploading to quarantine… ${Math.round((100 * e.loaded) / e.total)}%`);
    xhr.onload = () => {
      let body = null;
      try { body = tame(JSON.parse(xhr.responseText)); } catch { /* not JSON */ }
      const msg = (body && body.detail) || `HTTP ${xhr.status}`;
      xhr.status === 201 ? resolve(body) : reject(new Error(msg + (xhr.status === 415 ? ". Use \"Inspect any file\" to look inside it." : "")));
    };
    xhr.onerror = () => reject(new Error(NODEAD));
    const fd = new FormData();
    fd.append("file", file);
    if (pwOverride !== undefined) {
      if (pwOverride) fd.append("zip_password", pwOverride);
    } else {
      const pw = document.getElementById("zippw");
      if (pw && pw.value && zip) { fd.append("zip_password", pw.value); pw.value = ""; }  // sent once, kept in server memory only
    }
    xhr.send(fd);
  });
}

async function openAnalysis(id, name, opts) {
  const { quiet = false, noShow = false } = opts || {};
  const have = noShow ? -1 : SESSIONS.findIndex((t) => t.id === id);
  if (have >= 0) { show(have); return have; }  // it is open already
  const fail = (msg) => { if (quiet) throw new Error(msg); status(msg, true); return null; };
  status("Running static analysis… (large files can take a minute)");
  // WebKit drops requests that stay open ~1 minute, so a big file needs retries.
  // The server keeps working and answers 409 until the result is ready.
  let r = null;
  const until = Date.now() + 30 * 60 * 1000, at = CUR, tab = ACTIVE;
  let dead = 0;
  while (Date.now() < until) {
    const t0 = Date.now();
    try { r = await fetch(`/api/analysis/${id}/results`); dead = 0; } catch { r = null; dead += Date.now() - t0 < 2000 ? 1 : 0; }
    if (r && r.status !== 409) break;
    if (dead >= 5) return fail(NODEAD);  // refused at once, again and again: the program is gone, not busy
    await new Promise((ok) => setTimeout(ok, 3000));
  }
  if (!r) return fail("Analysis is taking too long or the connection was lost.");
  if (!r.ok) return fail(`Analysis failed: ${await detail(r)}`);
  const data = await json(r);
  const md = await reportText(id);
  snapshot();
  SESSIONS.push({ name: mid(name || data.filename, 32), full: line(name || data.filename), id, DATA: data, REPORT_MD: md, ACTIVE: "Overview", DISASM: Object.create(null), DIS_MEMBER: null, SIM: null, COMPARE: null, VT: null, HA: null });
  status("");
  if (!noShow && CUR === at && ACTIVE === tab) show(SESSIONS.length - 1);
  else { drawSessions(); if (!noShow) status(`${name || data.filename} is ready. Its tab is at the top of the window.`, false, 8); }  // the user went somewhere else meanwhile
  return SESSIONS.length - 1;
}

async function reportText(id) {
  try { const m = await fetch(`/api/reports/${id}?format=markdown`); return m.ok ? await m.text() : ""; } catch { return ""; }
}

// Everything that is not a program or a plain archive goes to the check for documents, mails and scripts.
const OFFICE = /\.(?:(?:doc|xls|ppt)[xmb]|(?:dot|xlt|pot|pps)[xm]|(?:xla|ppa)m|od[tspg]|vsd[xm])$/i;
async function isProgram(file) {
  if (OFFICE.test(file.name)) return false;
  try {
    const b = new Uint8Array(await file.slice(0, 4).arrayBuffer());
    return (b[0] === 0x4d && b[1] === 0x5a) || (b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) || (b[0] === 0x50 && b[1] === 0x4b);
  } catch { return true; }
}

async function analyze(file) {
  if (!(await isProgram(file))) return inspectAny(file);
  try {
    status("Uploading to quarantine…");
    const meta = await upload(file);
    await openAnalysis(meta.analysis_id, file.name);
  } catch (e) {
    status(e.message === NODEAD ? NODEAD : `Not analyzed: ${e.message}`, true);
  }
}

const BATCH_MAX = 100;
const csvCell = (v) => {
  let t = String(v ?? "");
  if (/^[=+\-@\t\r]/.test(t)) t = "'" + t;  // file names are hostile: stop spreadsheet formulas
  return /[",\n\r]/.test(t) ? '"' + t.replace(/"/g, '""') + '"' : t;
};

const PASS = new WeakMap();  // the password for files that joined a running batch
let BATCH = null, ROWS = [];  // the files of the running batch; the rows of the last one
async function analyzeMany(fileList) {
  const files = [...fileList].slice(0, BATCH_MAX);
  if (!files.length) return;
  if (BATCH) {  // files that come while a batch runs join it
    const room = [...fileList].slice(0, Math.max(0, BATCH_MAX - BATCH.length));
    BATCH.push(...room);
    if ((await Promise.all(room.map(isZip))).some(Boolean) && $("zippw").value) { const late = $("zippw").value; $("zippw").value = ""; room.forEach((f) => PASS.set(f, late)); }
    BATCH.over = BATCH.over || room.length < fileList.length;
    return;
  }
  if (files.length === 1) return analyze(files[0]);
  BATCH = files;
  BATCH.over = files.length < fileList.length;
  const pw = $("zippw").value;
  if ((await Promise.all(files.map(isZip))).some(Boolean)) $("zippw").value = "";  // used for every ZIP of this batch, then forgotten
  const rows = [];
  for (let i = 0; i < files.length; i++) {
    const f = files[i];
    PREFIX = `File ${i + 1} of ${files.length}: ${f.name}. `;
    status("");
    try {
      if (!(await isProgram(f))) {
        const fd = new FormData();
        fd.append("file", f);
        rows.push({ name: f.name, sid: null, doc: await postForm("/api/inspect", fd, "Sending the file…"), file: f });
        continue;
      }
      const meta = await upload(f, PASS.get(f) || pw);
      const idx = await openAnalysis(meta.analysis_id, f.name, { quiet: true, noShow: true });
      rows.push({ name: f.name, sid: idx == null ? null : SESSIONS[idx].id, d: idx == null ? null : SESSIONS[idx].DATA, err: null });
    } catch (e) {
      rows.push({ name: f.name, sid: null, err: e.message });
    }
  }
  PREFIX = "";
  BATCH = null;
  status(files.over ? `Only the first ${BATCH_MAX} files were analyzed.` : "");
  drawBatch(rows);
  openPage("batch");
}

const SIG_TEXT = {
  valid_for_this_file: "fits this file (signer NOT checked against a trust store)",
  file_modified_after_signing: "DOES NOT fit this file: it was changed after signing, or the signature was copied",
  signature_broken: "signature itself is broken",
  not_checked: "present, could not be checked",
};
const sigShort = (sg) => !sg ? "n/a" : !sg.present ? "none" : ({ valid_for_this_file: "fits file", file_modified_after_signing: "MODIFIED after signing", signature_broken: "broken" }[sg.verification && sg.verification.integrity] || "present, unchecked");

// Rows remember the analysis id, not a tab number: tabs can be closed and renumbered after the batch.
const rowIdx = (r) => (r.sid == null ? -1 : SESSIONS.findIndex((t) => t.id === r.sid));

function batchRow(r) {
  if (r.doc) { const j = r.doc, n = (j.answer ? j.answer.findings.filter((x) => x.level !== "info").length : 0) + j.findings.filter((x) => x.level === "high").length; return [r.name, j.file_type.format, j.hashes.sha256.slice(0, 16), fmtBytes(j.size_bytes), "", `${n} finding${n === 1 ? "" : "s"}`, "", "", j.verdict.label, ""]; }
  if (r.sid == null) return [r.name, r.err === "deleted" ? "" : "refused", "", "", "", "", "", "", "", r.err || "failed"];
  const d = r.d, hits = d.risk.terms.heuristic_hits;
  const pk = d.packing.inside && d.packing.inside.length ? `inside: ${d.packing.inside.length} packed` : [...new Set(d.packing.indicators.map((i) => i.type === "known_packer_section" ? i.packer : ({ upx_marker: "UPX", packer_section_name: "UPX", pyinstaller_bundle: "PyInstaller", high_section_entropy: "high entropy" }[i.type] || i.type)))].join(", ");
  const sg = d.structure && d.structure.signature;
  return [r.name, d.triage.file_type.format, d.triage.hashes.sha256.slice(0, 16), fmtBytes(d.triage.size_bytes), String(d.graph.nodes.length),
    `${hits.strong} / ${hits.weak}`, pk || "none", sigShort(sg), d.risk.model_score_100 == null ? "no verdict" : `${(d.risk.verdict || {}).label || ""} ${d.risk.model_score_100}%`.trim(), notRead(d)];
}
function notRead(d) {
  const n = (d.graph || {}).unread || 0;
  return (d.archive || {}).parse_error ? "NOT checked: the ZIP is damaged" : n ? `NOT fully checked: ${n} file(s) inside. Open it for the reason.` : "";
}

function drawBatch(rows) {
  const box = $("batch");
  ROWS = rows;
  const data = rows.map(batchRow);
  const head = ["File", "Type", "SHA-256 (start)", "Size", "Nodes", "Strong / weak hits", "Packing", "Signature", "Answer", ""];
  const csv = [head.slice(0, 9).concat(["Note"]), ...data].map((r) => r.map(csvCell).join(",")).join("\n");
  const open = async (i) => { if (rows[i].doc) return drawInspect(rows[i].file, rows[i].doc); const k = rowIdx(rows[i]); if (k >= 0) show(k); else await openAnalysis(rows[i].sid, rows[i].name); };
  const view = data.map((r, i) => r.map((c, j) => (j === 0 && (rows[i].sid != null || rows[i].doc) ? h("button", { class: "link", title: `Open ${c}`, onclick: () => open(i) }, c) : j === 9 ? (rows[i].sid != null || rows[i].doc ? h("div", {}, c ? h("div", { class: "status err" }, c) : "", h("button", { class: "ghost", onclick: () => open(i) }, "Open")) : c) : c)));
  $("batchbtn").hidden = false;
  box.replaceChildren(h("h2", {}, `Batch results (${rows.length} files)`),
    h("div", { class: "row" }, saver("mamzo_batch.csv", "\ufeff" + csv),
      ...(rows.some((r) => r.sid != null) ? [h("button", { class: "ghost", onclick: () => saveDocx("/api/reports/experiment?ids=" + rows.filter((r) => r.sid != null).map((r) => r.sid).slice(0, 100).join(","),
        "mamzo_experiment.docx", "Building the experiment report…") }, "Experiment report (.docx)")] : [])),
    table(head, view),
    h("div", { class: "note" }, "Strong and weak hits are rule matches on indicators, not a verdict. Open a row to see the evidence."));
}

const GROUPS = [["File", ["Overview", "Structure", "Imports", "Strings & IOCs", "Graph"]], ["Code", ["Disassembly", "Similar"]], ["Findings", ["ATT&CK", "YARA", "Behavior", "Evidence"]], ["Online lookup", ["VirusTotal", "Hybrid Analysis"]], ["", ["Report"]]];
const ICON = {
  Overview: "M2.5 2.5h11v11h-11zM2.5 6h11M6.5 6v7.5", Structure: "M3 2.5h10v3H3zM3 7h10v2.5H3zM3 11h10v2.5H3z", Imports: "M8 2v8M5 7l3 3 3-3M2.5 11v2.5h11V11", "Strings & IOCs": "M3 4h10M8 4v9M6 13h4",
  Graph: "M4.5 8a1.8 1.8 0 1 1-3.6 0a1.8 1.8 0 0 1 3.6 0M14.6 3.6a1.8 1.8 0 1 1-3.6 0a1.8 1.8 0 0 1 3.6 0M14.6 12.4a1.8 1.8 0 1 1-3.6 0a1.8 1.8 0 0 1 3.6 0M4.3 7.2l6.8-3M4.3 8.8l6.8 3",
  Disassembly: "M5 4L1.5 8L5 12M11 4l3.5 4L11 12M9 3L7 13", Similar: "M2.5 2.5h7v7h-7zM6.5 9.5v4h7v-7h-4", "ATT&CK": "M8 1.5v13M1.5 8h13M12.5 8a4.5 4.5 0 1 1-9 0a4.5 4.5 0 0 1 9 0", YARA: "M2 4h7M2 8h4M2 12h5M12.5 9a2.5 2.5 0 1 1-5 0a2.5 2.5 0 0 1 5 0M11.8 10.8L14 13",
  Behavior: "M1.5 8h3l2-5l3 10l2-5h3", Evidence: "M3 5V2.5h4L8.500 5H13v8.500H3zM5.500 9h5", VirusTotal: "M8 1.500l5.500 2v4c0 3.500-2.300 5.700-5.500 7c-3.200-1.300-5.500-3.500-5.500-7v-4z", "Hybrid Analysis": "M6 2h4M7 2v4.500L3 13.500h10L9 6.500V2M5 10h6", Report: "M4 1.500h5.500L12.500 4.500v10H4zM6 7h4.500M6 9.500h4.500M6 12h3",
  startbtn: "M2.500 7.500L8 2.500l5.500 5v6h-11zM6.500 13.500v-4h3v4", batchbtn: "M2 3h12v10H2zM2 6.300h12M2 9.600h12M6 3v10", hist: "M14 8a6 6 0 1 1-12 0a6 6 0 0 1 12 0M8 4.500V8l2.500 1.500", svc: "M2 5h12M2 11h12M6.500 5a1.500 1.500 0 1 1-3 0a1.500 1.500 0 0 1 3 0M12.500 11a1.500 1.500 0 1 1-3 0a1.500 1.500 0 0 1 3 0",
  modelbtn: "M3 13V9M6.300 13V5M9.700 13V7M13 13V3", aibtn: "M2 3h12v8H8l-3.500 3v-3H2z", manualbtn: "M8 4c-1.500-1.300-3.500-1.500-6-1.500v10c2.500 0 4.500.2 6 1.500c1.500-1.300 3.500-1.500 6-1.500v-10c-2.500 0-4.500.2-6 1.500zM8 4v10",
  light: "M11 8a3 3 0 1 1-6 0a3 3 0 0 1 6 0M8 1.500v1.500M8 13v1.500M1.500 8H3M13 8h1.500M3.400 3.400l1 1M11.600 11.600l1 1M3.400 12.600l1-1M11.600 4.400l1-1", dark: "M13.500 9.500A6 6 0 0 1 6.500 2.500a6 6 0 1 0 7 7z",
};
const icon = (k) => { const s = svg("svg", { viewBox: "0 0 16 16", "aria-hidden": "true" }); s.append(svg("path", { d: ICON[k] })); return s; };
for (const b of Object.values(PLACES)) if (b) $(b).prepend(icon(b));

function drawTabs() {
  $("tabs").replaceChildren(...(CUR < 0 ? [] : GROUPS.flatMap(([name, tabs]) => [h("div", { class: "grp" }, name), ...tabs.map((t) => {
    const on = t === ACTIVE && PAGE === "result";
    return h("button", { class: on ? "on" : "", "data-f": "tab:" + t, "aria-current": on ? "page" : "false", onclick: () => { ACTIVE = t; FILTER = ""; render(); openPage("result"); const b = $("tabs").querySelector(".on"); if (b) b.focus({ preventScroll: true }); } }, icon(t), t, ...(t === "Behavior" && (SESSIONS[CUR].RUNAT || SESSIONS[CUR].RUNWISH) ? [h("span", { class: "spin small", title: "The program is running" })] : []));
  })])));
}

// The head of the open file: name, light, and the file from its first byte to its last. A part is as wide as its share of the file
// and as strong in colour as its entropy.
let FILTER = "";
// What a run showed stands beside the light. It never changes the light and has no number.
function alarmTag() {
  const mine = SESSIONS[CUR];
  if (!mine.ASKED) {
    mine.ASKED = true;
    fetch(`/api/analysis/${mine.id}/evidence`).then((r) => (r.ok ? json(r) : null)).then(async (j) => {
      if (!j || !j.items.some((e) => ["sandbox", "strace", "speakeasy", "trace"].includes(e.kind)) || (mine.BEH && mine.BEH !== "loading")) return;
      const r = await fetch(`/api/analysis/${mine.id}/behavior`);
      if (r.ok) { mine.BEH = await json(r); if (SESSIONS[CUR] === mine && PAGE === "result") rerenderKeepScroll(); }
    }).catch(() => {});
  }
  const a = (mine.BEH && mine.BEH.alarm) || [];
  return a.length ? [h("button", { class: "alarm", title: a.map((x) => `${x.id} ${x.name}: ${x.what}`).join("\n"), onclick: () => { ACTIVE = "Behavior"; render(); openPage("result"); } }, `Run: ${a.length} warning${a.length > 1 ? "s" : ""}`)] : [];
}
function alarmBlock(b) {
  if (!b || !b.dynamic) return [];
  return [h("h3", {}, "Warning from the run"), b.alarm.length ? table(["What it did", "Technique", "Where it was seen"], b.alarm.map((x) => [`The program ${x.what}`, `${x.id}\n${x.name}`, x.evidence]))
    : h("div", {}, (((SESSIONS[CUR] || {}).EV || {}).items || []).some((e) => isRun(e) && cutShort(e)) ? "Nothing on the warning list was seen before the run was cut off. That is not a clean result." : "None of the actions on the warning list was seen: automatic start, code in another program, key logging, deleting itself or backups, encrypting files, a Windows name, a decoded address."),
  h("div", { class: "note" }, "This stands beside the light and does not change it: there is no weight that could be defended. " + (b.alarm.length ? "Treat the file as suspicious, whatever colour the light has; installers and updaters can do some of this too." : "A quiet run does not mean that the file is safe."))];
}
function fileParts() {
  const size = DATA.triage.size_bytes, s = DATA.structure, e = DATA.elf;
  let at = 0;
  const parts = [], add = (name, from, n, ent, run, what) => {
    from = Math.max(from, at); n = Math.min(n, size - from);
    if (!(n > 0)) return;
    if (from > at) parts.push({ name: "", size: from - at, ent: null, what: "Not part of any section" });
    parts.push({ name, size: n, ent, run, what: what || `Section ${name}` });
    at = from + n;
  };
  if (s && s.sections) for (const x of [...s.sections].filter((x) => x.raw_size && Number.isFinite(x.raw_offset)).sort((a, b) => a.raw_offset - b.raw_offset)) add(x.name, x.raw_offset, x.raw_size, x.entropy, x.executable);
  else if (e && e.sections) for (const x of [...e.sections].filter((x) => x.size && x.in_file && Number.isFinite(x.offset)).sort((a, b) => a.offset - b.offset)) add(x.name, x.offset, x.size, x.entropy, x.executable);
  if (!parts.length || parts.length > 90) return [];
  const ov = (s && s.overlay) || (e && e.overlay);
  if (ov && ov.present && Number.isFinite(Number(ov.offset))) add("attached data", Number(ov.offset), ov.size, null, false, "Data attached behind the program");
  if (at < size) parts.push({ name: "", size: size - at, ent: null, what: "Not part of any section" });
  return parts;
}
function drawHead() {
  const t = DATA.triage, ml = DATA.ml, p = ml && ml.available ? ml.malicious_probability : null, light = p === null ? "grey" : p >= 0.9 ? "red" : p >= 0.5 ? "amber" : "green";
  const pct = DATA.risk.model_score_100, parts = fileParts(), full = SESSIONS[CUR].full;
  const find = h("input", { type: "text", "data-f": "filter", placeholder: "Filter this page", "aria-label": "Filter the rows of this page", value: FILTER });
  find.addEventListener("input", () => { FILTER = find.value; filterPage(); });
  $("filehead").replaceChildren(h("div", { class: "who" }, h("h2", { title: full }, full), h("span", { class: "facts" }, `${t.file_type.format}, ${fmtBytes(t.size_bytes)}`),
    h("span", { class: "light" }, h("span", { class: "bulb " + light }), light === "green" ? "No strong sign, not proof of safety" : LAMP_TEXT[light], pct == null ? null : h("span", { class: "facts" }, `${pct}%`)), ...alarmTag(), find),
  ...(parts.length ? [h("div", { class: "map", role: "img", "aria-label": "The parts of the file in order: " + parts.filter((x) => x.name).map((x) => `${x.name} ${fmtBytes(x.size)}`).join(", ") },
    parts.map((x) => { const d = h("div", { class: x.run ? "x" : "", style: `flex:${x.size} 1 0`, title: `${x.what}\n${fmtBytes(x.size)}${x.ent == null ? "" : `, entropy ${x.ent} of 8`}${x.run ? "\nHolds code" : ""}` });
      if (x.ent != null) d.append(h("i", { style: `opacity:${(0.06 + 0.84 * Math.pow(Math.min(8, x.ent) / 8, 2.2)).toFixed(2)}` }));
      if (x.name && (x.size / t.size_bytes) * ($("main").clientWidth - 48) > x.name.length * 7.2 + 18) d.append(h("span", {}, h("b", {}, x.name)));
      return d; })),
  h("div", { class: "mapkey" }, h("span", {}, "First byte to last byte"), h("span", {}, "Entropy 0", h("i", {}), "8 (packed or encrypted)"), h("span", {}, "Striped parts hold code"))] : [h("div", { class: "mapkey" })]));
}
let RESIZED = 0;
window.addEventListener("resize", () => { clearTimeout(RESIZED); RESIZED = setTimeout(() => { if (CUR >= 0 && document.activeElement !== document.querySelector("#filehead input")) drawHead(); }, 150); });
function filterPage() {
  const q = FILTER.trim().toLowerCase();
  let hit = 0;
  for (const tr of $("panel").querySelectorAll("tr")) {
    if (tr.querySelector(":scope > th")) continue;
    tr.hidden = !!q && !tr.textContent.toLowerCase().includes(q);
    if (!tr.hidden) hit += 1;
  }
  for (const pre of $("panel").querySelectorAll("pre")) {
    if (pre.full === undefined) pre.full = pre.textContent;
    const lines = q ? pre.full.split("\n").filter((x) => x.toLowerCase().includes(q)) : null;
    pre.textContent = lines ? lines.join("\n") : pre.full;
    if (lines) hit += lines.length;
  }
  $("panel").querySelectorAll(".filtered").forEach((x) => x.remove());
  if (q) $("panel").prepend(h("div", { class: "note filtered" }, `${hit} row(s) on this page hold "${FILTER.trim()}". Lists that are cut are searched only in the part shown.`));
}

// Every heading and what stands under it becomes one block.
function blocks(list) {
  const out = [];
  let b = null;
  for (const x of list.flat()) {
    if (x == null) continue;
    if (x instanceof Node && x.tagName === "H3") out.push(b = h("div", { class: "blk" }, x));
    else if (b && !(x instanceof Node && x.classList.contains("unread"))) b.append(x);
    else out.push(x);
  }
  return out;
}

function render() {
  const nav = $("tabs");
  const p = $("panel"), old = document.activeElement, inside = nav.contains(old) || p.contains(old);
  // The page is built anew: the keyboard has to stay where it was.
  const same = inside && ((e) => (old.dataset && old.dataset.f ? e.dataset.f === old.dataset.f : e.tagName === old.tagName && e.textContent === old.textContent && e.type === old.type));
  const nth = inside && !old.dataset.f ? [...p.querySelectorAll(old.tagName)].filter(same).indexOf(old) : 0;
  const mark = inside && old.tagName === "INPUT" && old.type === "text" ? [old.selectionStart, old.selectionEnd] : null;
  drawTabs();
  if (!$("filehead").contains(old) || old.dataset.f !== "filter") drawHead();
  p.className = ACTIVE === "Overview" ? "two" : "";
  p.replaceChildren(...blocks({ Overview, Structure, Imports, "Strings & IOCs": Strings, Graph, Disassembly, Similar, "ATT&CK": Mitre, YARA: Yara, VirusTotal, "Hybrid Analysis": HybridAnalysis, Behavior, Evidence, Report }[ACTIVE]()));
  if (!p.querySelector(".unread")) p.prepend(...Unread());  // on every tab: a quiet page must not look like a clean file
  if (FILTER) filterPage();
  if (inside) {
    const now = [...nav.querySelectorAll("[data-f]"), ...p.querySelectorAll(old.dataset.f ? "[data-f]" : old.tagName)].filter(same)[Math.max(0, nth)];
    if (now) { now.focus({ preventScroll: true }); if (mark) now.setSelectionRange(...mark); }
  }
}

// A lookup counts only when every engine count is a real number (a missing field must not read as "nothing flagged").
const vtOk = (s) => !!s && ["malicious", "suspicious", "harmless", "undetected"].every((k) => Number.isFinite(s[k]));
function kv(pairs) {
  return h("div", { class: "kv" }, pairs.flatMap(([k, v]) => [h("div", {}, k), h("div", { class: "mono" }, Array.isArray(v) ? (v.join(", ") || "none") : v == null || v === "" || v === "null" ? "not known" : v)]));
}
function table(head, rows, cls) {
  return h("table", { class: cls || "" }, h("tr", {}, head.map((c) => h("th", {}, c))), rows.map((r) => h("tr", {}, r.map((c) => h("td", {}, c)))));
}

function Disassembly() {
  const root = DATA.detected_type === "pe" || DATA.detected_type === "elf";
  const members = (DATA.graph.nodes || []).filter((n) => (n.kind === "pe" || n.kind === "elf") && n.depth === 1 && n.label.includes("!"))
    .map((n) => n.label.slice(n.label.indexOf("!") + 1));
  if (!root && !members.length) return [...Unread(), h("div", { class: "note" }, (DATA.graph.nodes || []).some((n) => n.kind === "pe" || n.kind === "elf") ? "The programs are in an archive inside this archive. Click one in the Graph tab to see its first code, or take the inner archive out and open it as its own file." : "No program to disassemble in this sample.")];
  const picker = root ? [] : [h("div", { class: "note" }, "Choose a program inside the archive:"),
    h("nav", { class: "tabs" }, members.map((m) => h("button", { class: m === DIS_MEMBER ? "on" : "", onclick: () => { DIS_MEMBER = m; render(); } }, m)))];
  if (!root && !DIS_MEMBER) return picker;
  const key = root ? "" : DIS_MEMBER;
  const d = DISASM[key];
  if (d === undefined) {
    const store = DISASM;
    store[key] = null;
    const q = root ? "" : `?member=${encodeURIComponent(RAW.get(DIS_MEMBER) ?? DIS_MEMBER)}`;
    fetch(`/api/analysis/${SESSIONS[CUR].id}/disasm${q}`)
      .then(async (r) => { store[key] = r.ok ? await json(r) : { error: await detail(r) }; if (ACTIVE === "Disassembly" && DISASM === store) render(); })
      .catch(() => { store[key] = { error: "Request failed" }; if (ACTIVE === "Disassembly" && DISASM === store) render(); });
  }
  if (!d) return [...picker, h("div", { class: "note" }, "Disassembling…")];
  if (d.error) return [...picker, h("div", { class: "note" }, `Not available: ${d.error}`), retry(() => { delete DISASM[key]; render(); })];
  if (!d.supported) return [...picker, h("div", { class: "note" }, d.reason)];
  return [...picker, ...(root ? CodeMap() : [h("div", { class: "note" }, "For the code map, take this program out of the archive and open it as its own file.")]), h("h3", {}, "Entry point"),
    h("div", { class: "note" }, `${d.arch}, entry RVA ${d.entry_rva}, image base ${d.image_base}. ${d.note}${d.truncated ? " Listing truncated." : ""}`),
    d.calls.length ? kv([["Imported calls near entry", d.calls.join(", ")]]) : null,
    table(["Address", "Bytes", "Instruction", "Note"], d.instructions.map((i) => [i.address, i.bytes, `${i.mnemonic} ${i.operands}`.trim(), i.note || ""]), "asm")].filter(Boolean);
}

function Similar() {
  return [...CompareOriginal(), h("h3", {}, "Earlier analyses on this computer"), ...SimilarList()];
}

function SimilarList() {
  const id = SESSIONS[CUR].id;
  if (SIM === null) {
    SIM = false;
    const mine = SESSIONS[CUR];
    const done = (j) => { mine.SIM = j; if (SESSIONS[CUR] === mine) { SIM = j; if (ACTIVE === "Similar") render(); } };
    fetch(`/api/analysis/${id}/similar`).then(async (r) => (r.ok ? json(r) : { available: false, failed: true, matches: [], note: await detail(r) })).then(done).catch(() => done({ available: false, failed: true, matches: [], note: "Request failed" }));
  }
  if (!SIM) return [h("div", { class: "note" }, "Checking history…")];
  if (SIM.disabled) return [h("div", { class: "note" }, "The comparison with earlier files is switched off. Turn on \"Compare with earlier files\" at the top.")];
  if (!SIM.available) return [h("div", { class: "note" }, SIM.note), ...(SIM.failed ? [retry(() => { SIM = null; render(); })] : [])];
  const out = [h("div", { class: "note" }, `${SIM.note} Compared with ${SIM.history_size} earlier analysis(es).`)];
  if (!SIM.matches.length) out.push(h("div", {}, "No earlier analysis shares anything we track with this one. This does not mean it is new to the world, only to this computer."));
  SIM.matches.forEach((m) => out.push(h("h3", { class: "asis" }, `${m.filename || "unknown"} (${(m.analyzed_at || "").slice(0, 10)})`),
    h("ul", {}, m.reasons.map((r) => h("li", {}, r.detail))),
    h("div", { class: "row" },
      h("button", { class: "ghost", onclick: async () => {
        const mine = SESSIONS[CUR];  // the tab that asked: the answer belongs to it even if the user has switched tabs since
        try {
          const n = mine.CMPN = (mine.CMPN || 0) + 1;
          const r = await fetch(`/api/compare/${id}/${m.analysis_id}`);
          if (n !== mine.CMPN) return;  // another comparison was asked for meanwhile
          if (!r.ok) return status(`Compare failed: ${await detail(r)}`, true);
          mine.COMPARE = { with: m.filename, ...(await json(r)) };
          if (SESSIONS[CUR] === mine) { COMPARE = mine.COMPARE; render(); }
        } catch { status("Compare failed: request did not complete.", true); }
      } }, "Compare details"),
      h("button", { class: "ghost", onclick: () => openAnalysis(m.analysis_id, m.filename) }, "Open it"))));
  if (COMPARE) {
    out.push(h("h3", {}, `Comparison with ${COMPARE.with || "earlier analysis"}`),
      kv([["Imports only here", COMPARE.imports.only_a], ["Imports only there", COMPARE.imports.only_b], ["Imports shared", COMPARE.imports.shared],
          ["Shared network indicators", COMPARE.network.shared.join(", ") || "none"],
          ["Only here", COMPARE.network.only_a.join(", ") || "none"], ["Only there", COMPARE.network.only_b.join(", ") || "none"]]));
  }
  return out;
}

function PyiScripts(ct) {
  const rows = ((ct && ct.scripts) || []).filter((x) => x.type === "script" && !x.runtime_hook && (x.iocs.urls.length || x.iocs.ipv4.length));
  if (!rows.length) return [];
  return [h("h3", {}, "Indicators in the app's own scripts"),
    table(["Script", "URLs", "IPv4"], rows.map((x) => [x.name, ...[x.iocs.urls, x.iocs.ipv4].map((a) => a.slice(0, 5).join(", ") + (a.length > 5 ? `, and ${a.length - 5} more in the list of indicators` : ""))])),
    h("div", { class: "note" }, "Read in memory only. Also added to the IOC list. The library archive is not merged (documentation URLs).")];
}

function PyiContents(pk) {
  const arc = pk.pyinstaller && pk.pyinstaller.archive;
  if (!arc || !arc.entries || !arc.entries.length) return [];
  return [h("h3", {}, `PyInstaller archive (${arc.entry_count} entries, read in memory, nothing written or run)`),
    table(["Name", "Type", "Size"], arc.entries.map((e) => [e.name, e.type, fmtBytes(e.size)])),
    ...(arc.truncated ? [h("div", { class: "note" }, "List shortened.")] : []),
    ...PyiScripts(pk.pyinstaller.content)];
}

function MlBlock() {
  const ml = DATA.ml;
  if (!ml) return [];
  const body = ml.available
    ? [kv([["Estimate (0 to 1)", String(ml.malicious_probability)], ["Where it falls", ml.leans], ["Model", ml.model || ""]]),
       h("div", { class: "note" }, "Separate from the rules, not merged into a score. Pre-trained public EMBER2024 model, not calibrated on our own data; it can be wrong both ways. " + (ml.note || ""))]
    : [h("div", { class: "note" }, "Not available: " + (ml.reason || "optional model or packages not installed") + ". The rules above do not depend on it.")];
  return [h("h3", {}, "Machine-learning estimate (optional)"), ...body];
}

const LAMP_TEXT = { red: "Likely malicious", amber: "Suspicious", green: "No strong sign (this does not mean safe)", grey: "No verdict" };
function lamp(light, label, percent, big) {
  const l = LAMP_TEXT[light] ? light : "grey";
  return h("div", { class: "lamp" + (big ? " big" : "") },
    h("span", { class: "bulb " + l, role: "img", "aria-label": l + " light" }),
    h("div", {}, h("b", {}, label || LAMP_TEXT[l]), h("div", { class: "pct" }, percent === null || percent === undefined ? "no model score" : `${percent}% model score`)));
}
function lampOfData() {
  const ml = DATA.ml, p = ml && ml.available ? ml.malicious_probability : null;
  const light = p === null ? "grey" : p >= 0.9 ? "red" : p >= 0.5 ? "amber" : "green";
  const pct = DATA.risk.model_score_100 === undefined ? null : DATA.risk.model_score_100;
  return lamp(light, DATA.risk.verdict ? DATA.risk.verdict.label : "No verdict", pct, false);
}

// What was NOT read must be said first: a quiet result of an archive that could not be opened looks like a clean one.
function Unread() {
  const cut = (DATA.graph && DATA.graph.truncated) || [], bad = (DATA.archive || {}).parse_error;
  const count = (k) => cut.filter((t) => t.reason === k).length;
  const say = [];
  if (bad) say.push("This ZIP is damaged and could not be opened. Nothing in it was checked.");
  if (count("wrong_password")) say.push(`Wrong password: ${count("wrong_password")} file(s) could not be opened and were NOT checked. Type the right password on the Start page and choose the ZIP again.`);
  if (count("encrypted_member")) say.push(`${count("encrypted_member")} file(s) need a password and were NOT checked. Type it on the Start page (often "infected") and choose the ZIP again.`);
  if (count("aes_encryption_not_supported")) say.push(`${count("aes_encryption_not_supported")} file(s) use AES encryption, which is not supported, and were NOT checked.`);
  const rest = ((DATA.graph || {}).unread || 0) - ((DATA.graph || {}).unread_locked || 0) - count("aes_encryption_not_supported");
  if (rest > 0) say.push(`${rest} part(s) were skipped or cut. The Graph tab lists them.`);
  return say.map((x) => h("div", { class: "status err unread" }, x));
}

function Overview() {
  const t = DATA.triage, pk = DATA.packing;
  return [
    ...Unread(),
    ...(DATA.answer && DATA.answer.step !== "quiet" ? AnswerBlock(DATA.answer, true) : []),
    h("h3", {}, "Verdict"),
    lampOfData(),
    ...DynamicButton(),
    ...(((SESSIONS[CUR].BEH || {}).alarm || []).length ? [h("div", { class: "status warnbox" }, `The run showed that the program ${[...new Set(SESSIONS[CUR].BEH.alarm.map((x) => x.what))].join(", ")}. Treat it as suspicious, whatever colour the light has.`)] : []),
    h("div", {}, DATA.risk.model_score_100 === null || DATA.risk.model_score_100 === undefined ? "Risk score: not available for this file" + (DATA.ml && DATA.ml.reason ? " (" + DATA.ml.reason + ")" : "") : `Risk score: ${DATA.risk.model_score_100} / 100 (model score; it is not a probability)`),
    h("div", { class: "note" }, DATA.risk.verdict ? DATA.risk.verdict.basis : ""),
    h("h3", {}, "Sample"),
    kv([["Name", DATA.filename], ["Type", t.file_type.description], ["Size", fmtBytes(t.size_bytes)],
        ["MD5", t.hashes.md5], ["SHA-1", t.hashes.sha1], ["SHA-256", t.hashes.sha256], ["Analyzed", DATA.analyzed_at]]),
    h("h3", {}, "Packing and entropy"),
    kv([["Overall entropy", String(pk.overall_entropy)], ["Assessment", pk.assessment]]),
    ...(pk.indicators.length ? [table(["Indicator", "Section", "Detail"], pk.indicators.map((i) => [i.type, i.section || "", i.detail]))] : []),
    ...PyiContents(pk),
    h("h3", {}, "Rule results"),
    h("div", {}, DATA.risk.score === null ? "No score. " + DATA.risk.reason : String(DATA.risk.score)),
    h("div", { class: "note" }, `Heuristic hits: ${DATA.risk.terms.heuristic_hits.strong} strong, ${DATA.risk.terms.heuristic_hits.weak} weak. Findings are indicators, not a verdict.`),
    ...MlBlock(),
    h("h3", {}, "Coverage"),
    table(["Step", "Status"], Object.entries(DATA.coverage).map(([k, v]) => [k.replace(/^\d+[a-z]?_/, "").replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase()).replace(/\b(ioc|api|ml|shap|yara|mitre|upx)\b/gi, (w) => w.toUpperCase()).replace("Pyinstaller", "PyInstaller"), v])),
    h("h3", {}, "Limitations"),
    h("ul", {}, DATA.limitations.map((l) => h("li", {}, l))),
  ];
}

function Decoded(d) {
  if (!d || (!d.xor.length && !d.base64_urls.length)) return [];
  return [h("h3", {}, "Hidden strings (XOR and base64)"),
    table(["How", "Key / offset", "Decoded"], [...d.xor.map((x) => ["XOR " + x.kind, `${x.key} @ ${x.offset}`, x.decoded]), ...d.base64_urls.map((x) => ["base64 URL", "@ " + x.offset, x.decoded])]),
    h("div", { class: "note" }, d.limits + " A short marker can match by chance, so check the offset.")];
}

function PeExtra(x) {
  if (!x) return [];
  const dn = x.dotnet;
  return [h("h3", {}, "More PE facts"),
    kv([["Imphash", x.imphash || "none"], ["Rich header hash", x.rich_header || "none"], ["TLS callbacks", x.tls_callbacks == null ? "none" : String(x.tls_callbacks)],
        [".NET", dn ? `yes, CLR header ${dn.runtime_version || "?"}, metadata ${dn.metadata_version || "?"}` : "no"]]),
    ...(dn && dn.streams && dn.streams.length ? [table([".NET stream", "Size"], dn.streams.map((t) => [t.name, fmtBytes(t.size)])),
      ...(dn.unusual_streams && dn.unusual_streams.length ? [h("div", { class: "note" }, "Unusual streams: " + dn.unusual_streams.join(", "))] : []),
      h("div", { class: "note" }, dn.note)] : []),
    ...(x.anomalies.length ? [h("h3", {}, "Header anomalies"), table(["Type", "Detail"], x.anomalies.map((a) => [a.type, a.detail])),
      h("div", { class: "note" }, "Anomalies are hints. Installers and protected software trigger some of them too.")] : [])];
}

function Structure() {
  const s = DATA.structure, a = DATA.archive;
  if (a) {
    return [h("h3", {}, "ZIP container"),
      kv([["Entries", String(a.entry_count)], ["Uncompressed", fmtBytes(a.total_uncompressed_bytes || 0)], ["Compression ratio", String(a.compression_ratio)], ["Parse error", a.parse_error || "none"]]),
      h("h3", {}, "Indicators"), a.indicators.length ? table(["Type", "Detail"], a.indicators.map((i) => [i.type, i.detail])) : h("div", {}, "none"),
      h("h3", {}, "Members"), table(["Name", "Size", "Encrypted"], a.entries.map((e) => [e.name, fmtBytes(e.size), String(e.encrypted)]))];
  }
  if (DATA.elf) return Elf(DATA.elf);
  if (!s) return [h("div", {}, "No program structure available for this file.")];
  if (s.parse_error) return [h("div", { class: "status err" }, "PE parse error: " + s.parse_error)];
  return [h("h3", {}, "PE header"),
    kv([["Bits", String(s.bits)], ["Machine", s.machine], ["DLL", String(s.is_dll)], ["Subsystem", s.subsystem], ["Entry point RVA", s.entry_point_rva],
        ["Image base", s.image_base], ["Timestamp (UTC)", s.timestamp_utc || s.timestamp_note || "none"], ["Sections", String(s.number_of_sections)]]),
    h("div", { class: "note" }, "The compile timestamp is attacker-controlled: informational only."),
    h("h3", {}, "Sections"),
    table(["Name", "VA", "Virt size", "Raw size", "Entropy", "Flags"],
      s.sections.map((x) => [x.name, x.virtual_address, String(x.virtual_size), String(x.raw_size), String(x.entropy),
        [x.executable ? "X " : "", x.writable ? "W " : "", x.high_entropy ? "high-entropy " : "", x.packer_name_match ? "UPX-name" : ""].join("")])),
    ...PeExtra(DATA.pe_extra), ...Decoded(DATA.decoded_strings), ...OverlayAndSignature(s), ...Resources()];
}

function OverlayAndSignature(s) {
  const ov = s.overlay, sg = s.signature;
  if (!ov || !sg) return [];
  return [h("h3", {}, "Overlay and digital signature"),
    kv([["Overlay", ov.present ? `${fmtBytes(ov.size)} at ${ov.offset}` : "none"], ["Overlay entropy", ov.entropy == null ? "n/a" : String(ov.entropy)],
        ["Overlay looks like", ov.looks_like || (ov.present ? "unknown (first bytes " + ov.first_bytes + ")" : "n/a")],
        ["Signature", sg.present ? `present (${fmtBytes(sg.size)}): ${SIG_TEXT[(sg.verification || {}).integrity] || SIG_TEXT.not_checked}` : "none"],
        ...(sigSigner(sg))]),
    h("div", { class: "note" }, sg.note + (sg.verification ? " " + sg.verification.detail : ""))];
}

function sigSigner(sg) {
  const v = sg.verification;
  if (!v) return [];
  const rows = [];
  if (v.signer) rows.push(["Signer name (claimed, not trusted)", v.signer.subject], ["Issuer (claimed)", v.signer.issuer], ["Certificate valid", `${v.signer.not_before.slice(0, 10)} to ${v.signer.not_after.slice(0, 10)}`], ["Serial", v.signer.serial]);
  rows.push(["Digest check", v.digest_match == null ? "not done" : v.digest_match ? `matches (${v.digest_algorithm})` : `MISMATCH (${v.digest_algorithm})`],
            ["Signature maths", v.signature_math == null ? "not done" : v.signature_math ? "correct" : "WRONG"], ["Certificate chain", "not checked"]);
  return rows;
}

function Resources() {
  const r = DATA.resources;
  if (!r) return [];
  if (r.error) return [h("h3", {}, "Resources"), h("div", { class: "note" }, r.error)];
  return [h("h3", {}, `Resources (${r.entries.length}${r.truncated ? ", list shortened" : ""})`),
    r.entries.length ? table(["Type", "Name", "Language", "Size", "Entropy", "Holds a program"], r.entries.map((e) => [e.type, e.name, e.language || "", fmtBytes(e.size), e.entropy == null ? "" : String(e.entropy), e.embedded_pe ? "yes" : ""])) : h("div", {}, "none")];
}

function Imports() {
  const out = [h("h3", {}, "Suspicious API indicators")];
  const inside = (DATA.member_facts || {}).imports || [];
  if (DATA.archive) return [...Unread(), ...out, h("div", { class: "note" }, "From the programs inside the archive. The Graph tab shows each file by itself."),
    inside.length ? table(["File", "Function", "Category", "Why it matters"], inside.map((i) => [i.file, i.function, i.category, i.note])) : h("div", {}, "none in the files that were read")];
  out.push(DATA.import_indicators.length
    ? table(["DLL", "Function", "Category", "Why it matters"], DATA.import_indicators.map((i) => [i.dll, i.function, i.category, i.note]))
    : h("div", {}, "none"));
  out.push(h("h3", {}, "All imports"));
  if (DATA.imports.length) { const t = table(["DLL", "Functions"], DATA.imports.map((i) => [i.dll + (i.managed ? " (declared by .NET code)" : ""), i.functions.join(", ")])); t.className = "dll"; out.push(t); } else out.push(h("div", {}, "none"));
  if (DATA.exports.length) out.push(h("h3", {}, "Exports"), h("div", { class: "mono" }, DATA.exports.join(", ")));
  return out;
}

function Strings() {
  const i = DATA.iocs, sid = SESSIONS[CUR].id;
  const none = [], list = (name, arr) => { if (!arr.length) { none.push(name); return []; } return [h("h3", {}, `${name} (${arr.length})`), h("pre", {}, arr.join("\n"))]; };
  return [h("div", { class: "row" }, h("button", { class: "ghost", onclick: () => saveCsv(sid) }, "Save all indicators (CSV)"), h("span", { class: "note" }, "Also holds what the evidence and the sandbox found.")),
    ...list("URLs", i.urls), ...list("IPv4", i.ipv4), ...list("Host names written alone", i.hosts || []), ...list("Emails", i.emails), ...list("Registry keys", i.registry_keys), ...list("File paths", i.file_paths),
    ...list("Chat webhook / bot endpoints (secret part hashed)", i.exfil_endpoints || []), ...list("URLs ending in a script or blob name", i.gateway_urls || []),
    ...list("Browser / chat-app data paths", i.browser_data_paths || []), ...list("Strings seen in stealer or ransomware code (also in AV, backup and browser software)", i.family_markers || []),
    ...(none.length ? [h("h3", {}, "Not found in this file"), h("div", {}, none.join(", ") + ".")] : []),
    h("h3", {}, `ASCII strings (${DATA.strings.ascii.length}${DATA.strings.truncated ? ", truncated" : ""})`), h("pre", {}, DATA.strings.ascii.slice(0, 400).join("\n")), ...cut(DATA.strings.ascii, 400, "strings"),
    h("h3", {}, `UTF-16 strings (${DATA.strings.utf16.length})`), h("pre", {}, DATA.strings.utf16.slice(0, 200).join("\n")), ...cut(DATA.strings.utf16, 200, "strings")];
}

const KIND_COLOR = { pe: "#3b9cff", elf: "#3b9cff", zip: "#2fbfa8", file: "#8a96ad", url: "#c77dff", ip: "#c77dff" };
const LEVEL_COLOR = { high: "#ff6fb5", medium: "#e6c35c", low: "#3b9cff" };  // neutral: these are rule labels, not a risk rating
const LEVEL_TEXT = {
  high: "Strong rule matched (a confidence label, not a verdict).",
  medium: "Only weak rules matched.",
  low: "No rule matched. That is not proof the file is safe.",
};
const RING_COLOR = { bad: "#ff5470", warn: "#ff9a3c", ok: "#4cd7a0" };

// Outside evidence for one file: the worst of whatever VirusTotal / Hybrid Analysis answered. Counts are shown, no score is invented.
function ringOf(on) {
  const marks = [];
  if (on && on.vt && on.vt.state === "found" && vtOk(on.vt.stats)) marks.push(on.vt.stats.malicious > 0 ? "bad" : on.vt.stats.suspicious > 0 ? "warn" : "ok");
  if (on && on.ha && on.ha.state === "found") marks.push(on.ha.verdict === "malicious" ? "bad" : on.ha.verdict === "suspicious" ? "warn" : "ok");
  return ["bad", "warn", "ok"].find((m) => marks.includes(m)) || null;
}

function nodeOnline(mine, sha) {
  const on = { ...(mine.NODEON[sha] || {}) };
  if (sha === mine.DATA.triage.hashes.sha256) { if (mine.VT && !on.vt) on.vt = mine.VT; if (mine.HA && !on.ha) on.ha = mine.HA; }
  return on;
}

function rerenderKeepScroll() {
  const y = $("main").scrollTop;
  render();
  $("main").scrollTop = y;
}

function Graph() {
  const g = DATA.graph;
  const mine = SESSIONS[CUR];
  mine.SEL = mine.SEL || null; mine.NODE = mine.NODE || Object.create(null); mine.NODEON = mine.NODEON || Object.create(null);
  const pick = (id) => { mine.SEL = mine.SEL === id ? null : id; if (SESSIONS[CUR] === mine) rerenderKeepScroll(); };
  // Tree layout: a node sits level with its children, so every edge stays short and nothing crosses.
  const ids = new Set(g.nodes.map((n) => n.id));
  const kids = {}, hasParent = new Set();
  g.edges.forEach((e) => {
    if (!ids.has(e.source) || !ids.has(e.target) || e.source === e.target) return;
    // EXTRACTED_BY and LOADED_BY point from the inner item to its container/importer; NETWORK_BEACON_TO points from the file to a URL/IP string found inside it.
    const [parent, child] = e.type === "EXTRACTED_BY" || e.type === "LOADED_BY" ? [e.target, e.source] : [e.source, e.target];
    (kids[parent] = kids[parent] || []).push(child);
    hasParent.add(child);
  });
  const ROW = 52, COL = 250;
  const pos = {}, seen = new Set();
  let row = 0, maxLevel = 0;
  const place = (id, level) => {
    seen.add(id);
    maxLevel = Math.max(maxLevel, level);
    const sub = (kids[id] || []).filter((k) => !seen.has(k));
    const ys = [];
    sub.forEach((k) => { if (!seen.has(k)) ys.push(place(k, level + 1)); });
    const y = ys.length ? (ys[0] + ys[ys.length - 1]) / 2 : 40 + row++ * ROW;
    pos[id] = { x: 130 + level * COL, y, leaf: !ys.length };
    return y;
  };
  g.nodes.filter((n) => !hasParent.has(n.id)).forEach((n) => { if (!seen.has(n.id)) place(n.id, 0); });
  g.nodes.forEach((n) => { if (!seen.has(n.id)) place(n.id, 0); });
  const W = 130 + (maxLevel + 1) * COL + 260, H = 40 + Math.max(1, row) * ROW + 20;
  const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "group", "aria-label": "Files and what is inside them", style: `width:${W}px;height:${H}px;max-width:none` });
  g.edges.forEach((e) => {
    const a = pos[e.source], b = pos[e.target];
    if (!a || !b) return;
    const color = e.type === "NETWORK_BEACON_TO" ? "#a99bd6" : e.type === "LOADED_BY" ? "#4cd7a0" : "#4aa8ff";
    const mx = (a.x + b.x) / 2;
    const path = svg("path", { d: `M${a.x} ${a.y} C${mx} ${a.y} ${mx} ${b.y} ${b.x} ${b.y}`, fill: "none", stroke: color, "stroke-width": 2, opacity: 0.8, ...(e.type === "NETWORK_BEACON_TO" ? { "stroke-dasharray": "5 4" } : {}) });
    path.append(svg("title", {}, e.type === "NETWORK_BEACON_TO" ? "string found in the file (not proof of contact)" : e.type));
    root.append(path);
  });
  const nameOf = (n) => (n.kind === "url" || n.kind === "ip" ? n.label : n.label.split(/[!/\\]/).pop() || n.label);
  g.nodes.forEach((n) => {
    const p = pos[n.id];
    const ring = ringOf(nodeOnline(mine, n.id));
    if (mine.SEL === n.id) root.append(svg("circle", { cx: p.x, cy: p.y, r: 22, fill: "none", class: "picked", "stroke-width": 2, "stroke-dasharray": "4 3" }));
    const c = svg("circle", { "data-f": "node:" + n.id, tabindex: 0, role: "button", "aria-label": vis(`${n.kind}: ${n.label}`), "aria-pressed": mine.SEL === n.id ? "true" : "false", cx: p.x, cy: p.y, r: 14, fill: (n.level && LEVEL_COLOR[n.level]) || KIND_COLOR[n.kind] || "#8a96ad", style: "cursor:pointer" });
    if (ring) { c.setAttribute("stroke", RING_COLOR[ring]); c.setAttribute("stroke-width", "5"); }
    c.append(svg("title", {}, `${n.kind}: ${n.label}${n.level ? "\n" + LEVEL_TEXT[n.level] : ""}${ring ? "\nOnline check: " + ({ bad: "flagged", warn: "suspicious", ok: "nothing flagged" })[ring] : ""}`));
    c.addEventListener("click", () => pick(n.id));
    c.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(n.id); } });
    const label = short(nameOf(n), 34);
    const t = p.leaf
      ? svg("text", { x: p.x + 20, y: p.y + 4, fill: "#dce8ff", "font-size": 12, style: "cursor:pointer" }, label)
      : svg("text", { x: p.x, y: p.y - 22, fill: "#dce8ff", "font-size": 12, "text-anchor": "middle", style: "cursor:pointer" }, label);
    t.setAttribute("stroke", "#050e1f"); t.setAttribute("stroke-width", "5"); t.setAttribute("paint-order", "stroke"); t.setAttribute("stroke-linejoin", "round");
    t.append(svg("title", {}, n.label));
    t.addEventListener("click", () => pick(n.id));
    root.append(c, t);
  });
  const dot = (color, text) => h("span", {}, h("i", { class: "dot", style: `background:${color}` }), text);
  const legend = h("div", { class: "legend" },
    dot(LEVEL_COLOR.high, "program: strong rule fired"), dot(LEVEL_COLOR.medium, "program: weak rules only"), dot(LEVEL_COLOR.low, "program: no rule fired (not proof of safety)"),
    dot(KIND_COLOR.zip, "ZIP"), dot(KIND_COLOR.file, "other file"), dot(KIND_COLOR.url, "URL / IP"),
    h("span", {}, "Thick ring = VirusTotal / Hybrid Analysis result for a file you checked (red flagged, orange suspicious, green nothing flagged)."),
    h("span", {}, "Blue edge: found inside. Green: loaded by. Dashed violet: a URL/IP string found in the file (not proof it ever contacts it)."));
  const sel = mine.SEL ? g.nodes.find((n) => n.id === mine.SEL) : null;
  const box = h("div", { class: "graphbox" }, root);
  return [h("div", { class: "note" }, `${g.nodes.length} nodes, ${g.edges.length} edges. Click a node for details (or go to it with Tab and press Enter). Colors come from the app's named rules, not from a score. Limits: depth ${g.limits.max_depth}, ${g.limits.max_nodes} nodes.`),
    legend,
    h("div", { class: sel ? "graphwrap with" : "graphwrap" }, box, sel ? NodePanel(mine, sel, g) : null),
    ...(g.truncated.length ? [h("h3", {}, "Skipped or truncated"), table(["Reason", "Detail"], g.truncated.map((t) => [t.reason, t.detail]))] : [])];
}

function NodePanel(mine, n, g) {
  const head = [h("div", { class: "row" }, h("h3", { class: "asis" }, n.label.split(/[!/\\]/).pop() || n.label), h("button", { class: "ghost", onclick: () => { mine.SEL = null; rerenderKeepScroll(); } }, "Close"))];
  if (n.kind === "url" || n.kind === "ip") {
    const from = g.edges.filter((e) => e.target === n.id && e.type === "NETWORK_BEACON_TO").map((e) => (g.nodes.find((x) => x.id === e.source) || {}).label || e.source);
    return h("div", { class: "nodepanel" }, ...head, kv([["Kind", n.kind === "url" ? "URL found in a file's strings" : "IP address found in a file's strings"], ["Value", n.label], ["Found in", from.join(", ") || "unknown"]]),
      h("div", { class: "note" }, "A string inside a file is an indicator. It does not prove the file ever contacted it."));
  }
  const d = mine.NODE[n.id];
  if (d === undefined) {
    mine.NODE[n.id] = null;
    fetch(`/api/analysis/${mine.id}/node/${n.id}`)
      .then(async (r) => { mine.NODE[n.id] = r.ok ? await json(r) : { error: await detail(r) }; if (SESSIONS[CUR] === mine && ACTIVE === "Graph") rerenderKeepScroll(); })
      .catch(() => { mine.NODE[n.id] = { error: "Request failed" }; if (SESSIONS[CUR] === mine && ACTIVE === "Graph") rerenderKeepScroll(); });
  }
  const out = [...head, kv([["Kind", n.kind], ["SHA-256", n.id], ["Size", n.size_bytes == null ? null : `${n.size_bytes} bytes`]])];
  out.push(n.level ? h("div", { class: "lvl " + n.level }, LEVEL_TEXT[n.level]) : h("div", { class: "note" }, n.kind === "pe" ? "No rule result for this file." : "Not a program, so the rules do not score it."));
  if (!d) return h("div", { class: "nodepanel" }, ...out, h("div", { class: "note" }, d === null ? "Loading details…" : ""));
  if (d.error) return h("div", { class: "nodepanel" }, ...out, h("div", { class: "note" }, `Details not available: ${d.error}`), retry(() => { delete mine.NODE[n.id]; rerenderKeepScroll(); }));

  const iocs = d.iocs || {};
  const list = (name, arr) => (arr && arr.length ? [h("h4", {}, `${name} (${arr.length})`), h("pre", {}, arr.slice(0, 25).join("\n") + (arr.length > 25 ? `\n… ${arr.length - 25} more` : ""))] : []);
  if (d.heuristics) {
    out.push(h("h4", {}, "Rules that fired"),
      d.heuristics.length ? table(["Rule", "Strength", "Evidence"], d.heuristics.map((x) => [x.rule_id + " " + x.name, h("span", { class: "tag " + x.strength }, x.strength), x.evidence.map((e) => e.detail).join("; ")])) : h("div", { class: "note" }, "none"));
    out.push(h("h4", {}, "ATT&CK techniques (indicators only)"),
      d.mitre.length ? table(["ID", "Technique", "Rules"], d.mitre.map((m) => [m.technique_id, m.name, m.rules.join(", ")])) : h("div", { class: "note" }, "none"));
    out.push(h("h4", {}, "Imports worth a look"),
      d.import_indicators.length ? table(["DLL", "Function", "Why"], d.import_indicators.slice(0, 60).map((i) => [i.dll, i.function, `${i.category}: ${i.note}`])) : h("div", { class: "note" }, "none"));
    out.push(h("h4", {}, "Packing"), kv([["Overall entropy", String(d.packing.overall_entropy)], ["Indicators", d.packing.indicators.map((i) => i.detail).join("; ") || "none"]]));
  }
  out.push(...list("URLs", iocs.urls), ...list("IPv4", iocs.ipv4), ...list("Host names written alone", iocs.hosts || []), ...list("Emails", iocs.emails), ...list("Registry keys", iocs.registry_keys), ...list("File paths", iocs.file_paths),
    ...list("Chat webhook / bot endpoints (secret part hashed)", iocs.exfil_endpoints), ...list("URLs ending in a script or blob name", iocs.gateway_urls),
    ...list("Browser / chat-app data paths", iocs.browser_data_paths), ...list("Strings seen in stealer or ransomware code", iocs.family_markers));
  if (d.disasm) {
    out.push(h("h4", {}, "Code at the entry point"));
    if (!d.disasm.supported) out.push(h("div", { class: "note" }, d.disasm.reason));
    else out.push(h("div", { class: "note" }, `${d.disasm.arch}, entry RVA ${d.disasm.entry_rva}. ${d.disasm.note}`),
      d.disasm.calls.length ? kv([["Imported calls near entry", d.disasm.calls.join(", ")]]) : null,
      h("pre", { class: "code" }, d.disasm.instructions.slice(0, 40).map((i) => `${i.address}  ${(i.mnemonic + " " + i.operands).trim().padEnd(34)}${i.note ? "; " + i.note : ""}`).join("\n")));
  }
  // Online check for this one file: only its hash is sent.
  const on = mine.NODEON[n.id] || {};
  const svcs = [["virustotal", "vt", "VirusTotal"], ["hybrid", "ha", "Hybrid Analysis"]].filter(([id]) => NET.services[id] && NET.services[id].configured && NET.services[id].enabled);
  out.push(h("h4", {}, "Online check (hash only)"));
  if (!svcs.length) out.push(h("div", { class: "note" }, "Add a service in Services to check this file's hash online."));
  svcs.forEach(([id, slot, title]) => {
    const r = on[slot];
    const btn = h("button", { class: "ghost", onclick: async () => {
      mine.NODEON[n.id] = { ...(mine.NODEON[n.id] || {}), [slot]: { state: "loading" } }; rerenderKeepScroll();
      let j; try { j = await json(await fetch(`/api/intel/${id}/lookup/${n.id}`)); } catch { j = { state: "offline", message: "Request failed." }; }
      mine.NODEON[n.id] = { ...(mine.NODEON[n.id] || {}), [slot]: j }; if (SESSIONS[CUR] === mine && ACTIVE === "Graph") rerenderKeepScroll();
    } }, r && r.state !== "loading" ? `Check ${title} again` : `Check ${title}`);
    let line = "";
    if (r && r.state === "loading") line = "asking…";
    else if (r && r.state === "found") line = slot === "vt" ? (!vtOk(r.stats) ? "VirusTotal gave an incomplete answer" : `${r.stats.malicious} malicious, ${r.stats.suspicious} suspicious, ${r.stats.harmless + r.stats.undetected} harmless or undetected`) : `verdict ${r.verdict || "not given"}, threat score ${r.threat_score == null ? "not given" : r.threat_score}`;
    else if (r) line = r.message || r.state;
    out.push(h("div", { class: "row" }, btn, h("span", { class: "note" }, line)));
  });
  return h("div", { class: "nodepanel" }, ...out.filter(Boolean));
}

function Mitre() {
  const out = [h("h3", {}, "ATT&CK techniques (from imports and strings)")];
  out.push(DATA.mitre.length ? table(["ID", "Technique", "Rules", "Evidence"], DATA.mitre.map((m) => [m.technique_id, m.name, m.rules.join(", "), String(m.evidence_count)])) : h("div", {}, "none kept"));
  const kept = new Set(DATA.mitre.map((m) => m.technique_id)), weak = [...new Set(DATA.heuristics.flatMap((x) => x.techniques))].filter((t) => !kept.has(t)).sort();
  if (weak.length) out.push(h("div", { class: "note" }, `Only weak rules point to ${weak.join(", ")}. The Behavior tab shows them with their level.`));
  out.push(h("div", { class: "note" }, "Indicators only: the API names suggest a capability, they do not prove the behavior ran."));
  out.push(h("h3", {}, "Heuristic rule hits"));
  out.push(DATA.heuristics.length
    ? table(["Rule", "Strength", "Techniques", "Evidence"], DATA.heuristics.map((x) => [x.rule_id + " " + x.name, h("span", { class: "tag " + x.strength }, x.strength), x.techniques.join(", "), x.evidence.map((e) => `${e.artifact}: ${e.detail}`).join("; ")]))
    : h("div", {}, "none"));
  return out;
}

const downloaded = (name) => `Downloaded ${name} (in the Downloads folder of your browser)`;
function saver(name, text, label) {
  return h("button", { class: "ghost", onclick: async () => {
    if (typeof text === "function") { try { text = await text(); } catch { return status("Not saved: " + NODEAD, true); } }
    if (window.pywebview && window.pywebview.api) {
      try {
        const r = await window.pywebview.api.save_text(name, text);
        status(r.saved ? "Saved to " + r.path : "");
      } catch { status(NOTSAVED, true); }
    } else {
      // Browser mode (no native window): fall back to a normal download.
      const a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
      a.download = name;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 5000);
      status(downloaded(name));
    }
  } }, label || "Save…");
}

function Yara() {
  const out = [...YaraScan(), h("div", { class: "note" }, DATA.yara.note)];
  if (!DATA.yara.rules.length) out.push(h("div", {}, "No rule generated: no specific string was found, and imports alone are not enough."));
  DATA.yara.rules.forEach((r) => out.push(h("h3", { class: "asis" }, r.artifact), h("div", { class: "row" }, saver(`${r.sha256.slice(0, 12)}.yar`, r.rule)), h("pre", {}, r.rule)));
  return out;
}

function VirusTotal() {
  const mine = SESSIONS[CUR];
  const run = async () => {
    mine.VT = { state: "loading" };
    if (SESSIONS[CUR] === mine) { VT = mine.VT; render(); }
    let j;
    try { j = await json(await fetch(`/api/analysis/${mine.id}/virustotal`)); } catch { j = { state: "offline", message: "Could not reach VirusTotal." }; }
    mine.VT = j;
    if (SESSIONS[CUR] === mine) { VT = j; if (ACTIVE === "VirusTotal") render(); }
  };
  const intro = h("div", { class: "note" }, "Optional. Only this file's SHA-256 hash is sent to VirusTotal, never the file. It tells you whether other people's antivirus engines already know this exact file. It is outside evidence, not our verdict.");
  if (!NET.services.virustotal || !NET.services.virustotal.configured) {
    return [intro, h("div", { class: "row" }, "No API key yet. A free VirusTotal account gives you one (Profile, API key)."), h("button", { onclick: () => { openServices(true); } }, "Add key in Services")];
  }
  const sha = DATA.triage.hashes.sha256;
  const head = [intro, kv([["SHA-256 sent", sha]])];
  if (!VT) return [...head, h("div", { class: "row" }, h("button", { onclick: run }, "Check on VirusTotal"))];
  if (VT.state === "loading") return [...head, h("div", { class: "note" }, "Asking VirusTotal…")];
  const again = h("div", { class: "row" }, h("button", { class: "ghost", onclick: run }, "Check again"));
  if (VT.state === "found" && !vtOk(VT.stats)) return [...head, h("div", { class: "warn" }, "VirusTotal knows this file but gave an incomplete answer, so no result is shown."), again];
  if (VT.state === "found") {
    const s = VT.stats, total = s.malicious + s.suspicious + s.harmless + s.undetected;
    return [...head, h("h3", {}, "Result"),
      kv([["Engines flagging it", `${s.malicious} malicious, ${s.suspicious} suspicious, out of ${total} that gave an answer`],
          ["Threat label", VT.threat_label || "none given"], ["Family names", VT.threat_names.join(", ") || "none given"],
          ["Type", VT.type], ["Seen under names", VT.names.join(", ") || "none"], ["VirusTotal page", VT.link]]),
      h("div", { class: "note" }, "A low count does not prove a file is safe, and a high count can include false alarms. Compare it with the evidence in the other tabs."), again];
  }
  const cls = VT.state === "not_found" ? "warn" : "bad";
  return [...head, h("div", { class: cls }, VT.message || "Failed."), VT.link ? kv([["VirusTotal page", VT.link]]) : null, again].filter(Boolean);
}

function HybridAnalysis() {
  const mine = SESSIONS[CUR];
  const run = async () => {
    mine.HA = { state: "loading" };
    if (SESSIONS[CUR] === mine) { HA = mine.HA; render(); }
    let j;
    try { j = await json(await fetch(`/api/analysis/${mine.id}/hybrid`)); } catch { j = { state: "offline", message: "Could not reach Hybrid Analysis." }; }
    mine.HA = j;
    if (SESSIONS[CUR] === mine) { HA = j; if (ACTIVE === "Hybrid Analysis") render(); }
  };
  const intro = h("div", { class: "note" }, "Optional. Only this file's SHA-256 hash is sent to Hybrid Analysis, never the file. It shows whether their sandbox already ran this exact file and what it concluded. It is outside evidence, not our verdict.");
  const svc = NET.services.hybrid;
  if (!svc || !svc.configured) {
    return [intro, h("div", { class: "row" }, "No API key yet. A free Hybrid Analysis account gives you one (profile menu, API key tab)."), h("button", { onclick: () => { openServices(true); } }, "Add key in Services")];
  }
  const head = [intro, kv([["SHA-256 sent", DATA.triage.hashes.sha256]])];
  if (!HA) return [...head, h("div", { class: "row" }, h("button", { onclick: run }, "Check on Hybrid Analysis"))];
  if (HA.state === "loading") return [...head, h("div", { class: "note" }, "Asking Hybrid Analysis…")];
  const again = h("div", { class: "row" }, h("button", { class: "ghost", onclick: run }, "Check again"));
  if (HA.state === "found") {
    const none = "not given";
    return [...head, h("h3", {}, "Result"),
      kv([["Sandbox reports", HA.finished == null || HA.finished === HA.reports ? String(HA.reports) : `${HA.reports} (${HA.finished} finished, the rest failed to run)`], ["Verdict (worst of the finished reports)", HA.verdict || none],
          ["Threat score", HA.threat_score == null ? none : `${HA.threat_score} / 100`], ["Antivirus engines flagging it (their own scan)", HA.av_detect == null ? none : `${HA.av_detect}%`],
          ["Family names", HA.families.join(", ") || none], ["Verdict per environment", HA.environments.join("; ") || none],
          ["Last analysis", HA.last_analysis || none], ["Hybrid Analysis page", HA.link]]),
      h("div", { class: "note" }, "A sandbox verdict describes what happened when it ran there. It can miss behavior that waits or checks its environment. Compare it with the evidence in the other tabs."), again];
  }
  const cls = HA.state === "not_found" ? "warn" : "bad";
  return [...head, h("div", { class: cls }, HA.message || "Failed."), HA.link ? kv([["Hybrid Analysis page", HA.link]]) : null, again].filter(Boolean);
}

async function saveDocx(url, name, busy, body) {
  status(busy);
  let r;
  try { r = await fetch(url, body ? { method: "POST", body } : undefined); } catch { r = null; }
  if (!r || !r.ok) return status("Could not build the Word file" + (r ? ": " + await detail(r) : "."), true);
  const blob = await r.blob();
  if (window.pywebview && window.pywebview.api && window.pywebview.api.save_b64) {
    const b64 = await new Promise((ok) => { const fr = new FileReader(); fr.onload = () => ok(String(fr.result).split(",")[1]); fr.readAsDataURL(blob); });
    try {
      const out = await window.pywebview.api.save_b64(name, b64);
      status(out.saved ? "Saved to " + out.path : "");
    } catch { status(NOTSAVED, true); }
  } else {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    status(downloaded(name));
  }
}

function wordButton() {
  return h("button", { class: "ghost", onclick: () => saveDocx(`/api/reports/${SESSIONS[CUR].id}?format=docx`,
    `mamzo_report_${DATA.triage.hashes.sha256.slice(0, 12)}.docx`, "Building the Word report…") }, "Save as Word (.docx)");
}

function Report() {
  const mine = SESSIONS[CUR];
  if (!REPORT_MD) return [h("div", { class: "note" }, "The report could not be read."), retry(async () => { mine.REPORT_MD = await reportText(mine.id); if (SESSIONS[CUR] === mine) { REPORT_MD = mine.REPORT_MD; if (ACTIVE === "Report") render(); } })];
  return [h("div", { class: "row" }, wordButton(), saver(`mamzo_report_${DATA.triage.hashes.sha256.slice(0, 12)}.md`, REPORT_MD, "Save Markdown…"),
          saver(`mamzo_result_${DATA.triage.hashes.sha256.slice(0, 12)}.json`, async () => {
            const [analysis, evidence, behavior] = await Promise.all(["results", "evidence", "behavior"].map(async (x) => { const r = await fetch(`/api/analysis/${mine.id}/${x}`); if (!r.ok) throw new Error(); return r.json(); }));
            return JSON.stringify({ analysis, evidence, behavior }, null, 2);
          }, "Save JSON…")),
    h("pre", {}, REPORT_MD),
    h("h3", {}, "Verdict light"), lampOfData(),
    h("div", { class: "note" }, "Colour and percentage come from the EMBER2024 model score only. Red from 90%, amber from 50%, green below 50%. It is a raw model score, not a probability and not proof; green means no strong sign, not safe.")];
}

const input = $("file");
$("pick").addEventListener("click", () => input.click());
input.addEventListener("change", () => { if (input.files.length) analyzeMany(input.files); input.value = ""; });
$("linkform").addEventListener("submit", (e) => { e.preventDefault(); const u = $("linkurl").value.trim(); if (u) checkLink(u); else $("linkurl").focus(); });
$("openbtn").addEventListener("click", () => input.click());
$("startbtn").addEventListener("click", () => openPage("start"));
$("batchbtn").addEventListener("click", () => openPage("batch"));
document.addEventListener("keydown", (e) => { if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "o") { e.preventDefault(); input.click(); } });
// A file can be dropped anywhere in the window.
window.addEventListener("dragover", (e) => { e.preventDefault(); if (e.dataTransfer && [...e.dataTransfer.types].includes("Files")) document.body.classList.add("over"); });
window.addEventListener("dragleave", (e) => { if (!e.relatedTarget) document.body.classList.remove("over"); });
window.addEventListener("drop", (e) => { e.preventDefault(); document.body.classList.remove("over"); if (e.dataTransfer && e.dataTransfer.files.length) analyzeMany(e.dataTransfer.files); });

function setTheme(light) {
  document.documentElement.dataset.theme = light ? "light" : "dark";
  const b = $("themebtn");
  b.title = light ? "Dark colours" : "Light colours";
  b.replaceChildren(icon(light ? "dark" : "light"));
}
setTheme(false);
$("themebtn").addEventListener("click", async () => {
  const light = document.documentElement.dataset.theme !== "light";
  setTheme(light);
  try { await fetch("/api/settings", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ light_theme: light }) }); } catch { /* the colours stay for this run */ }
});

async function drawRecent() {
  const box = $("recentlist");
  let rows = [];
  try { const r = await fetch("/api/history"); if (r.ok) rows = await json(r); } catch { /* the History page says what is wrong */ }
  box.replaceChildren(...(rows.length ? rows.slice(0, 9).map((r) => h("button", { class: "file", title: r.filename, onclick: () => openAnalysis(r.analysis_id, r.filename) }, h("span", {}, r.filename), h("span", {}, fmtBytes(r.size_bytes)), h("span", {}, localTime(r.created_at))))
    : [h("div", { class: "note" }, "Files that you analyze are listed here. They stay on this computer until you delete them in History.")]));
}

// A button that asks once more before it deletes.
function twice(label, sure, act) {
  let armed = false;
  const b = h("button", { class: "ghost", onclick: async () => {
    if (armed) { armed = false; b.textContent = label; return act(); }
    armed = true; b.textContent = sure;
    setTimeout(() => { armed = false; b.textContent = label; }, 5000);
  } }, label);
  return b;
}

// Close the tabs of analyses that no longer exist.
function gone(ids) {
  for (let i = SESSIONS.length - 1; i >= 0; i--) if (!ids || ids.includes(SESSIONS[i].id)) closeSession(i);
  if (!ids) { $("batchbtn").hidden = true; ROWS = []; }
  else if (ROWS.some((r) => ids.includes(r.sid))) drawBatch(ROWS.map((r) => (ids.includes(r.sid) ? { name: r.name, sid: null, err: "deleted" } : r)));
}

async function showHistory() {
  let rows;
  try {
    const r = await fetch("/api/history");
    if (!r.ok) return status(`Could not load history: ${await detail(r)}`, true);
    rows = await json(r);
  } catch { return status("Could not load history: request did not complete.", true); }
  const box = $("historylist"), y = PAGE === "history" ? $("main").scrollTop : 0;
  box.replaceChildren(rows.length ? table(["File", "Type", "Size", "When", ""], rows.map((r) => [r.filename, r.detected_type, fmtBytes(r.size_bytes), localTime(r.created_at),
    h("div", { class: "row" }, h("button", { class: "ghost", onclick: () => openAnalysis(r.analysis_id, r.filename) }, "Open"),
      twice("Delete", "Delete for good?", async () => {
        let d;
        try { d = await fetch(`/api/analysis/${r.analysis_id}`, { method: "DELETE" }); } catch { return status("Not deleted: " + NODEAD, true); }
        if (!d.ok) return status(`Could not delete: ${await detail(d)}`, true);
        gone([r.analysis_id]);
        await showHistory();
      }))])) : h("div", { class: "note" }, "No analyses yet. Files that you analyze are listed here."));
  if (PAGE !== "history") openPage("history");
  $("main").scrollTop = y;
}
$("hist").addEventListener("click", showHistory);
const mem = $("mem");
fetch("/api/settings").then((r) => r.json()).then((j) => { mem.checked = j.history_enabled; setTheme(j.light_theme); });
mem.addEventListener("change", async () => {
  try {
    const r = await fetch("/api/settings", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ history_enabled: mem.checked }) });
    if (!r.ok) throw new Error(await detail(r));
  } catch (e) { mem.checked = !mem.checked; return status(`The setting was not saved: ${e.message || "request failed"}`, true); }
  status(mem.checked ? "New files are compared with the ones analyzed before." : "New files are not compared with earlier ones. History still lists them until you delete them.", false, 5);
  SIM = null;
  SESSIONS.forEach((t) => { t.SIM = null; });
  if (CUR >= 0 && ACTIVE === "Similar") render();
});
let FORGET = 0;
$("forget").addEventListener("click", async () => {
  const b = $("forget"), label = "Delete history";
  if (!FORGET) {
    b.textContent = "Delete ALL analyses and samples?";
    FORGET = setTimeout(() => { FORGET = 0; b.textContent = label; }, 5000);
    return;
  }
  clearTimeout(FORGET); FORGET = 0; b.textContent = label;
  try {
    let r = await fetch("/api/history", { method: "DELETE" });
    if (!r.ok) return status(`Could not delete: ${await detail(r)}`, true);
    r = await r.json();
    await fetch("/api/history/memory", { method: "DELETE" });
    gone(null);
    await showHistory();
    status(`Deleted ${r.deleted} analysis(es) with their samples, results and evidence.` + (r.still_running ? ` ${r.still_running} still running and kept.` : ""), false, 6);
  } catch { status("Could not delete: request did not complete.", true); }
});

// ---- optional online services (hash lookups; only the SHA-256 is ever sent) ----
let NET = { online: false, types: [], services: {} };
let ADDING = false;

async function refreshNet() {
  try {
    const j = await (await fetch("/api/intel/status")).json();
    NET = { online: j.online, types: j.types || [], services: j.services || {} };
  } catch { NET = { ...NET, online: false }; }
  // online === null: no service is switched on, so the app contacts nobody (not even to test the connection)
  $("net").className = "net " + (NET.online ? "on" : "off");
  $("netlabel").textContent = NET.online === null ? "Local only" : NET.online ? "Online" : "Offline";
}

const intelCall = async (method, path, body) => {
  const r = await fetch("/api/intel/" + path, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  return r.json();
};

function openServices() {
  ADDING = false;
  drawServices();
  openPage("services");
}

function drawServices() {
  const box = $("services");
  const msg = h("div", { class: "note" }, "");
  const say = (t, cls) => { msg.textContent = t; msg.className = "note " + (cls || ""); };
  const reload = async () => { await refreshNet(); drawServices(); if (DATA && CUR >= 0) render(); };
  const types = NET.types || [];
  const mine = types.filter((t) => NET.services[t.id] && NET.services[t.id].configured);
  const free = types.filter((t) => t.available && !(NET.services[t.id] && NET.services[t.id].configured));
  const soon = types.filter((t) => !t.available).map((t) => t.title);

  const rows = mine.map((t) => {
    const info = NET.services[t.id];
    const on = h("input", { type: "checkbox", title: "Use this service" });
    on.checked = info.enabled;
    on.addEventListener("change", async () => { await intelCall("PATCH", t.id, { enabled: on.checked }); await reload(); });
    const name = h("input", { type: "text", value: info.name, maxlength: "40", "aria-label": "Service name" });
    name.addEventListener("change", async () => { await intelCall("PATCH", t.id, { name: name.value.trim() }); await reload(); });
    return h("div", { class: "row svcrow" }, on, name,
      h("span", { class: "note" }, `${t.title} · key ${info.hint}`),
      h("button", { class: "ghost", onclick: async () => { say("Testing…"); let r; try { r = await intelCall("POST", t.id + "/test"); } catch { return say(NODEAD, "bad"); } say(`${info.name}: ${r.message}`, r.ok ? "good" : "bad"); } }, "Test"),
      h("button", { class: "ghost", onclick: async () => { await intelCall("PUT", t.id, { api_key: "" }); await reload(); } }, "Remove"));
  });

  const parts = [h("h3", {}, "Services"),
    h("div", { class: "note" }, "Optional. Only a file's SHA-256 hash is sent to a service, never the file. Keys stay in a private file on this computer and are never shown again. Tick a service to use it.")];
  parts.push(...(rows.length ? rows : [h("div", { class: "note" }, "No service added yet. The app works fully without one.")]));

  if (ADDING || (!rows.length && free.length)) {
    const HELP = {
      virustotal: "VirusTotal: free key from virustotal.com (profile, API key). 4 lookups a minute and 500 a day, non-commercial use.",
      hybrid: "Hybrid Analysis: free account at hybrid-analysis.com, then profile menu, API key tab, Create API key. A new free account gets a restricted key, which is enough to search by hash.",
    };
    const kind = h("select", {}, ...free.map((t) => h("option", { value: t.id }, t.title)));
    const help = h("div", { class: "note" }, HELP[free[0].id] || "");
    kind.addEventListener("change", () => { help.textContent = HELP[kind.value] || ""; });
    const name = h("input", { type: "text", placeholder: "Name (optional)", maxlength: "40" });
    const key = h("input", { type: "text", class: "secret", placeholder: "Paste the API key", autocomplete: "off", spellcheck: "false" });
    parts.push(h("h3", {}, "Add a service"),
      help,
      h("div", { class: "row" }, kind, name),
      h("div", { class: "row" }, key,
        h("button", { class: "ghost", onclick: async () => {
          let t = "";
          try { t = (await navigator.clipboard.readText()).trim(); } catch { /* the web view may block this; ask the app instead */ }
          if (!t) {
            try { const r = await (await fetch("/api/intel/clipboard")).json(); if (r.ok) t = r.key; else return say(r.message, "bad"); }
            catch { return say("Could not read the clipboard. Click the box and paste with Cmd+V (Ctrl+V on Windows).", "bad"); }
          }
          key.value = t; say("Pasted. Press Save.", "good");
        } }, "Paste"),
        h("button", { onclick: async () => {
          if (!key.value.trim()) return say("Paste a key first.", "bad");
          const saved = await intelCall("PUT", kind.value, { api_key: key.value, name: name.value.trim() });
          if (saved.detail) return say(typeof saved.detail === "string" ? saved.detail : "The key was not accepted.", "bad");
          ADDING = false; await reload();
        } }, "Save"),
        rows.length ? h("button", { class: "ghost", onclick: () => { ADDING = false; drawServices(); } }, "Cancel") : null));
  } else if (free.length) {
    parts.push(h("div", { class: "row" }, h("button", { class: "ghost", onclick: () => { ADDING = true; drawServices(); } }, "+ Add service")));
  }
  if (soon.length) parts.push(h("div", { class: "note" }, "Planned, not available yet: " + soon.join(", ") + "."));
  parts.push(msg);
  box.replaceChildren(...parts);
}
$("svc").addEventListener("click", () => openServices());

// ---- User manual: manual.md rendered with a small safe renderer (text nodes only, no innerHTML) ----
function mdInline(text) {
  const out = [];
  const re = /(\*\*[^*]+\*\*|`[^`]+`|https?:\/\/[^\s)]+)/g;
  let last = 0, m;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const t = m[0];
    if (t.startsWith("**")) out.push(h("b", {}, t.slice(2, -2)));
    else if (t.startsWith("`")) out.push(h("code", {}, t.slice(1, -1)));
    else out.push(h("a", { href: t.replace(/[.,;:]+$/, ""), target: "_blank", rel: "noopener noreferrer" }, t));
    last = m.index + t.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

function mdRender(src) {
  const lines = src.replace(/\r/g, "").split("\n");
  const out = [];
  let i = 0;
  while (i < lines.length) {
    const ln = lines[i];
    if (!ln.trim()) { i++; continue; }
    if (ln.startsWith("```")) {
      const code = [];
      i++;
      while (i < lines.length && !lines[i].startsWith("```")) code.push(lines[i++]);
      i++;
      out.push(h("pre", {}, code.join("\n")));
    } else if (/^#{1,3} /.test(ln)) {
      const lvl = ln.match(/^#+/)[0].length;
      out.push(h("h" + (lvl + 1), { class: "mh" }, mdInline(ln.replace(/^#+ /, ""))));
      i++;
    } else if (ln.startsWith("|")) {
      const rows = [];
      while (i < lines.length && lines[i].startsWith("|")) rows.push(lines[i++]);
      const cells = (r) => r.replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
      const head = cells(rows[0]);
      const body = rows.slice(2).map(cells);
      out.push(h("table", { class: "mtable" }, h("tr", {}, head.map((c) => h("th", {}, mdInline(c)))), body.map((r) => h("tr", {}, r.map((c) => h("td", {}, mdInline(c)))))));
    } else if (/^(- |\d+\. )/.test(ln)) {
      const ordered = /^\d+\. /.test(ln);
      const items = [];
      while (i < lines.length && /^(- |\d+\. )/.test(lines[i])) items.push(lines[i++].replace(/^(- |\d+\. )/, ""));
      const list = h(ordered ? "ol" : "ul", {}, items.map((t) => h("li", {}, mdInline(t))));
      if (ordered) list.setAttribute("start", ln.match(/^\d+/)[0]);
      out.push(list);
    } else {
      const para = [];
      while (i < lines.length && lines[i].trim() && !/^(```|#{1,3} |\||- |\d+\. )/.test(lines[i])) para.push(lines[i++]);
      out.push(h("p", {}, mdInline(para.join(" "))));
    }
  }
  return out;
}

let MANUAL_LOADED = false;
async function toggleManual() {
  const box = $("manual");
  openPage("manual");
  if (MANUAL_LOADED) return;
  try {
    const r = await fetch("manual.md");
    if (!r.ok) throw new Error("HTTP " + r.status);
    box.replaceChildren(...mdRender(await r.text()));
    MANUAL_LOADED = true;
  } catch (e) {
    box.replaceChildren(h("div", { class: "note" }, "The manual could not be loaded: " + e.message));
  }
}
$("manualbtn").addEventListener("click", toggleManual);

// ---- AI (MCP): shows how to connect an AI client and can add MAMZO to Claude Desktop's config ----
function copyBlock(title, text) {
  return h("div", {}, h("div", { class: "note" }, title),
    h("pre", {}, text),
    h("button", { class: "ghost", onclick: (ev) => { navigator.clipboard.writeText(text).then(() => { ev.target.textContent = "Copied"; }).catch(() => { ev.target.textContent = "Select the text and copy it"; }); } }, "Copy"));
}

async function toggleAI() {
  const box = $("ai");
  openPage("ai");
  box.replaceChildren(h("div", { class: "note" }, "Loading..."));
  let info;
  try {
    const r = await fetch("/api/ai/info");
    if (!r.ok) throw new Error("HTTP " + r.status);
    info = await r.json();
  } catch (e) {
    box.replaceChildren(h("div", { class: "note" }, "Could not load: " + e.message));
    return;
  }
  const status = h("div", { class: "note" }, info.configured_in_claude_desktop ? "Claude Desktop already has a MAMZO entry." : "Claude Desktop does not have MAMZO yet.");
  const msg = h("div", { class: "note" }, "");
  const add = h("button", { class: "ghost", onclick: async () => {
    if (!confirm("Add MAMZO to Claude Desktop's config?\n\n" + info.claude_desktop_config + "\n\nA backup copy of the file is made first. Nothing else in it is changed.")) return;
    msg.textContent = "Working...";
    try {
      const r = await fetch("/api/ai/claude-desktop", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ folders: [] }) });
      const j = await r.json();
      if (!r.ok) throw new Error(j.detail || ("HTTP " + r.status));
      msg.textContent = "Done. " + j.next + (j.backup ? " Backup: " + j.backup : "");
      status.textContent = "Claude Desktop now has a MAMZO entry.";
    } catch (e) { msg.textContent = "Not done: " + e.message; }
  } }, "Add MAMZO to Claude Desktop");
  box.replaceChildren(
    h("h2", { class: "mh" }, "Connect an AI (MCP)"),
    h("p", {}, "MAMZO has no chat of its own. An AI client that supports MCP (Claude Desktop, Claude Code, others) starts MAMZO in the background and calls its tools to analyze files and read the results. The AI has its own account; MAMZO needs no AI key. Samples are never executed, and the AI can read sample files only from the folder below. It can also read the results of every analysis in your History."),
    ...(info.problem ? [h("div", { class: "note" }, info.problem)] : []),
    h("p", {}, "Folder the AI may read (put samples here): ", h("code", {}, info.samples_folder)),
    status, add, msg,
    h("h3", {}, "Or set it up by hand"),
    copyBlock("Claude Desktop: add this to " + info.claude_desktop_config + ", then quit and reopen Claude Desktop", info.json),
    copyBlock("Claude Code: run this in a terminal", info.claude_code_command),
    h("h3", {}, "Then ask the AI"),
    copyBlock("Example prompt", "Call mamzo_info, then analyze a sample from the allowed folder with MAMZO and summarize the structure, imports and indicators. Then read the risk section and report the verdict and model score exactly as MAMZO gives them, as a model estimate, not proof."),
    h("div", { class: "note" }, "Text from a sample is untrusted: do not give the AI other tools that can change files or run commands while it reads a hostile sample."),
  );
}
$("aibtn").addEventListener("click", toggleAI);

// ---- Model: facts about the bundled ML model ----
async function toggleModel() {
  const box = $("model");
  openPage("model");
  box.replaceChildren(h("div", { class: "note" }, "Checking the model file..."));
  let m;
  try {
    const r = await fetch("/api/model/info");
    if (!r.ok) throw new Error("HTTP " + r.status);
    m = await r.json();
  } catch (e) {
    box.replaceChildren(h("div", { class: "note" }, "Could not load: " + e.message));
    return;
  }
  const row = (k, v) => h("tr", {}, h("td", {}, k), h("td", {}, h("code", {}, String(v))));
  const state = m.ready ? "Ready: the model is the published file and can run."
    : !m.exists ? "Not available: the model file was not found, so files get no verdict."
    : m.sha256_matches === false ? "Not used: the file is not the one the EMBER2024 authors published (hash differs)."
    : "Not available: the packages lightgbm or thrember are missing.";
  box.replaceChildren(
    h("h2", { class: "mh" }, "ML model behind the verdict"),
    h("p", {}, state),
    h("p", {}, m.source + ". MAMZO did not train or change it."),
    h("table", {},
      row("File", m.name), row("Location", m.path || "not set"),
      row("Size (bytes)", m.size_bytes ?? "-"), row("SHA-256", m.sha256 || "-"),
      row("Published SHA-256", m.expected_sha256), row("Hash matches", m.sha256_matches == null ? "not checked" : m.sha256_matches ? "yes" : "NO"),
      row("Packaged app", m.packaged ? "yes" : "no"), row("lightgbm / thrember", m.libraries.lightgbm + " / " + m.libraries.thrember),
      row("Likely malicious from", m.malicious_at), row("Suspicious from", m.suspicious_at)),
    h("div", { class: "note" }, m.note),
  );
}
$("modelbtn").addEventListener("click", toggleModel);

// ---- Inspect any file: type, hidden programs, verdict light ----
function postForm(url, fd, label) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", url);
    xhr.upload.onprogress = (e) => e.lengthComputable && status(`${label} ${Math.round((100 * e.loaded) / e.total)}%`);
    xhr.onload = () => {
      let body = null;
      try { body = tame(JSON.parse(xhr.responseText)); } catch { /* not JSON */ }
      xhr.status >= 200 && xhr.status < 300 ? resolve(body) : reject(new Error((body && body.detail) || `HTTP ${xhr.status}`));
    };
    xhr.onerror = () => reject(new Error(NODEAD));
    xhr.send(fd);
  });
}

// ---- Links: the address is read first and nobody is contacted; the site is asked only after a second press ----
let LINK = 0;
async function checkLink(url, look, bare) {
  const n = ++LINK;
  status(look ? "Asking the site… it can take half a minute." : "Reading the address…");
  let r;
  try { r = await fetch("/api/link", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url, look: !!look, without_query: !!bare }) }); } catch { return status(NODEAD, true); }
  if (n !== LINK) return;
  if (!r.ok) return status(await detail(r), true);
  status("");
  drawLink(await json(r));
}
function drawLink(j) {
  const cutQ = h("input", { type: "checkbox" });
  // The part of the name that counts stands out: everything before it can be chosen freely by its owner.
  const at = j.belongs_to ? j.url.toLowerCase().indexOf(j.belongs_to.toLowerCase(), Math.max(0, j.url.toLowerCase().indexOf(j.host.toLowerCase()) + j.host.length - j.belongs_to.length)) : -1;
  const shown = at < 0 ? [j.url] : [j.url.slice(0, at), h("b", {}, j.url.slice(at, at + j.belongs_to.length)), j.url.slice(at + j.belongs_to.length)];
  const web = /^https?:/i.test(j.url);
  $("linkview").replaceChildren(
    h("div", { class: "row" }, h("h2", {}, "Link check"), h("button", { class: "ghost", onclick: () => saveDocx(`/api/link/${j.id}/report`, "mamzo_link.docx", "Building the Word report…") }, "Save as Word (.docx)")),
    h("div", { class: "addr" }, ...shown), ...(j.belongs_to ? [h("div", { class: "note" }, `This address belongs to ${j.belongs_to}. Only that part of the name counts.`)] : []),
    ...AnswerBlock({ ...j, unread: j.asked_site ? [] : [{ where: "the page", why: "only the address was read; the site was not asked" }] }, false),
    ...(web ? [h("h3", {}, j.asked_site ? "Ask the site again" : "Look at the page"),
      h("p", { class: "note" }, "MAMZO asks the site for the page from this computer, follows the link to its end and reads what comes back. No script runs and nothing is saved. It also asks the public register when the name was created, and VirusTotal if you added a key. The owner of the site can see that somebody opened the link, and a personal link can tell them that your mail address is in use."),
      h("div", { class: "row" }, h("button", { onclick: () => checkLink(j.url, true, cutQ.checked) }, "Look at the page"), ...(j.url.includes("?") ? [h("label", { class: "sw" }, cutQ, "Leave out the part after the ? (it can be personal; the page may then look different)")] : []))] : []),
    ...(j.way.length ? [h("h3", {}, "The way of the link"), table(["Step", "Address", "Answer", "Computer"], j.way.map((w, i) => [String(i + 1), w.url, w.status == null ? "none" : String(w.status), w.ip || ""]))] : []),
    ...(Object.keys(j.page).length ? [h("h3", {}, "What stands there"), kv(Object.entries(j.page).map(([k, v]) => [{ type: "Declared as", size: "Size", certificate: "Certificate", registered: "Name registered", is: "Content", title: "Title", password: "Asks for a password" }[k] || k, k === "size" ? fmtBytes(v) : v === true ? "yes" : v === false ? "no" : String(v)]))] : []),
  );
  openPage("linkview");
}

let INSPECT = 0, INSPECTED = 0;  // the newest request; the newest one that was answered
async function inspectAny(file) {
  const n = ++INSPECT;
  try {
    const fd = new FormData();
    fd.append("file", file);
    status("Sending the file to look inside it…");
    const j = await postForm("/api/inspect", fd, "Sending the file…");
    if (n !== INSPECT) return INSPECTED === INSPECT ? status("") : undefined;  // another file was chosen meanwhile
    INSPECTED = n;
    status("");
    drawInspect(file, j);
  } catch (e) {
    if (n !== INSPECT) return;
    status(`Inspect failed: ${e.message}`, true);
  }
}

async function openProgram(file, offset) {
  try {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("offset", String(offset));
    status("Cutting the program out of the file (in memory)…");
    const meta = await postForm("/api/inspect/extract", fd, "Sending the file…");
    await openAnalysis(meta.analysis_id, `${file.name} @${offset}`);
  } catch (e) {
    status(`Could not open the program: ${e.message}`, true);
  }
}

// The answer to "may I open it?": three steps, no number, and every step names what was found.
function AnswerBlock(a, small) {
  const WEIGHT = { high: "serious", warn: "check", info: "note" };
  return [
    ...(small ? [h("h3", {}, "Documents and other files in this archive")] : []),
    h("div", { class: "ans " + (small ? "" : "big ") + a.step }, h("b", {}, a.label), h("span", {}, a.why)),
    ...(a.findings.length ? [small ? null : h("h3", {}, "What was found"), table(["Weight", ...(a.findings[0].where ? ["Where"] : []), "Finding"], a.findings.map((f) => [h("span", { class: "tag " + (f.level === "high" ? "serious" : "weak") }, WEIGHT[f.level]), ...(f.where ? [f.where] : []), f.text]))] : []),
    ...((a.unread || []).length ? [small ? null : h("h3", {}, "Not checked"), table(["Where", "Why"], a.unread.map((u) => [u.where, u.why]))] : []),
    ...(small ? [] : [h("h3", {}, "What to do"), h("ul", {}, a.do.map((x) => h("li", {}, x)))]),
  ].filter(Boolean);
}
function drawInspect(file, j) {
  const box = $("inspectview"), v = j.verdict, a = j.answer;
  const progs = j.programs.map((p) => [
    p.location, `${p.format} ${p.bits}-bit${p.is_dll ? " DLL" : ""}${p.machine ? " " + p.machine : ""}`, String(p.offset), fmtBytes(p.size),
    p.ml && p.ml.available ? `${Math.min(100, Math.floor(Math.round(p.ml.malicious_probability * 1e6) / 1e4))}%` : (p.ml ? p.ml.reason : ""),
    p.format === "PE" ? h("button", { class: "ghost", onclick: () => openProgram(file, p.offset) }, "Open full analysis") : "",
  ]);
  box.replaceChildren(
    h("div", { class: "row" }, h("h2", { class: "mh" }, line(j.filename)), h("button", { class: "ghost", onclick: () => { const fd = new FormData(); fd.append("file", file); saveDocx("/api/inspect/report", "mamzo_check.docx", "Building the Word report…", fd); } }, "Save as Word (.docx)")),
    ...(a ? AnswerBlock(a, false) : []),
    ...(!a || v.light !== "grey" && v.percent != null ? [lamp(v.light, v.label, v.percent, true), h("p", {}, v.basis)] : []),
    ...(a && a.mail ? [h("h3", {}, "The mail"), kv(Object.entries(a.mail).filter(([, x]) => x))] : []),
    ...(a && a.links.length ? [h("h3", {}, `Addresses in the file (${a.links.length})`), h("div", { class: "note" }, "An address in the list is not bad by itself. They are text here and cannot be clicked."), table(["Address", "Where", "How", "Note", ""], a.links.slice(0, 200).map((x) => [x.url, x.where, x.how, x.note || "", h("button", { class: "ghost", onclick: () => checkLink(x.url) }, "Check")])), ...cut(a.links, 200, "addresses")] : []),
    h("div", { class: "note" }, v.caution),
    h("h3", {}, "File"),
    kv([["Name", j.filename], ["Type", j.file_type.description], ["Size", fmtBytes(j.size_bytes)], ["SHA-256", j.hashes.sha256],
        ["Format ends at byte", j.format_ends_at === null || j.format_ends_at === undefined ? "not determined" : String(j.format_ends_at)],
        ["Programs found", String(j.programs.length)]]),
    ...(j.findings.length || !a ? [h("h3", {}, "Programs and extra data in the bytes"), j.findings.length ? h("ul", {}, j.findings.map((f) => h("li", { class: "f-" + f.level }, f.text))) : h("div", {}, "Nothing unusual found.")] : []),
    ...(j.programs.length ? [h("h3", {}, "Programs inside"), table(["Where", "Kind", "Starts at byte", "Size", "Model score", ""], progs)] : []),
    h("div", { class: "note" }, j.scope),
  );
  openPage("inspectview");
}

$("inspectbtn").addEventListener("click", () => $("inspectfile").click());
$("inspectfile").addEventListener("change", () => { const f = $("inspectfile").files[0]; $("inspectfile").value = ""; if (f) inspectAny(f); });

openPage("start");
refreshNet();
setInterval(refreshNet, 30000);
// Only when MAMZO runs in an ordinary browser tab: closing the tab would leave the program running.
fetch("/api/quit").then((r) => (r.ok ? r.json() : null)).then((j) => {
  if (j && j.app_window) {  // this window has no internet: links open in the normal browser
    document.addEventListener("click", (e) => {
      const a = e.target.closest && e.target.closest('a[target="_blank"]');
      if (!a) return;
      e.preventDefault();
      fetch("/api/open-link", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: a.href }) }).then((r) => { if (!r.ok) status("Open this address in your browser: " + a.href); });
    });
  }
  if (!j || !j.available) return;
  const b = h("button", { class: "ghost", onclick: async () => { await fetch("/api/quit", { method: "POST" }); document.body.replaceChildren(h("p", { class: "note", style: "padding:40px" }, "MAMZO has stopped. You can close this tab.")); } }, "Quit MAMZO");
  $("manualbtn").after(b);
}).catch(() => {});

// ---- Evidence: a packet capture, Procmon CSV, process dump or findings text that was recorded elsewhere ----
const EV_WHERE = { sandbox: "sandbox", strace: "strace", speakeasy: "emulator", sample: "the sample", pcap: "capture", trace: "trace", dump: "memory", memtext: "findings text" };

const badBox = (d) => {
  const names = { pid: "PID (a whole number)", utc_offset: "UTC offset (hours from -14 to 14, for example 2)", date: "Date (YYYY-MM-DD)", process: "Process name", marker: "Text to find" };
  const which = (Array.isArray(d) ? d : []).map((e) => names[(e.loc || []).slice(-1)[0]]).filter(Boolean);
  return which.length ? `Check this box: ${which.join(", ")}.` : "Check the values in the boxes.";
};

async function evidenceCall(mine, method, path, fd, url) {
  if (mine.EVBUSY) return;
  mine.EVBUSY = true;
  mine.EVMSG = method === "POST" ? (url ? "The sample is in the sandbox…" : "Reading the file… a large dump can take a minute.") : "";
  const redraw = () => { if (SESSIONS[CUR] === mine && (ACTIVE === "Evidence" || ACTIVE === "Behavior")) rerenderKeepScroll(); };
  redraw();
  try {
    const r = await fetch(url || `/api/analysis/${mine.id}/evidence${path}`, { method, body: fd });
    if (!r.ok) { const d = await detail(r); mine.EVMSG = typeof d === "string" ? d : badBox(d); mine.EVERR = true; } else {
      mine.EV = await json(r); mine.EVMSG = ""; mine.EVERR = false; mine.BEH = null;
      if (method !== "GET") {  // the report has a section for this
        mine.REPORT_MD = await reportText(mine.id);
        if (SESSIONS[CUR] === mine) REPORT_MD = mine.REPORT_MD;
      }
    }
  } catch {
    // WebKit can drop a request that stays open about a minute; the server still finishes reading. Look for the result before giving up.
    const had = JSON.stringify(((mine.EV || {}).items || []).map((e) => e.id));
    let done = false, dead = 0;
    for (let i = 0; method === "POST" && i < 45 && !done && dead < 5; i++) {
      await new Promise((ok) => setTimeout(ok, 3000));
      try {
        const r = await fetch(`/api/analysis/${mine.id}/evidence`);
        const j = r.ok ? await json(r) : null;
        if (j && JSON.stringify(j.items.map((e) => e.id)) !== had) {
          mine.EV = j; mine.BEH = null; done = true;
          mine.REPORT_MD = await reportText(mine.id);
          if (SESSIONS[CUR] === mine) REPORT_MD = mine.REPORT_MD;
        }
        dead = 0;
      } catch { dead += 1; }
    }
    mine.EVMSG = done ? "" : dead >= 5 || method !== "POST" ? NODEAD : "No answer came. The work may still be running: open this tab again later.";
    mine.EVERR = !done;
  }
  mine.EVBUSY = false;
  redraw();
}

function evNotes(f) {
  return [...f.notes.map((n) => h("div", { class: "warn" }, n)), h("div", { class: "note" }, f.caution)];
}

function evPcap(f) {
  const rep = f.conversations.filter((c) => c.repeats && c.repeats.regular);
  return [kv([["Frames", String(f.frames)], ["From / to (UTC)", `${f.first_packet_utc || "?"} to ${f.last_packet_utc || "?"}`], ["TCP connections", String(f.tcp_connections)],
      ["HTTP exchanges", `${f.http_total} (${f.http_answered} answered, ${f.http_posts} POST)`]]),
    ...(rep.length ? [h("h3", {}, "Repeated at a steady pace"), table(["From", "To", "Connections", "Median gap", "Typical spread"], rep.map((c) => [c.client, `${c.server}:${c.port}`, String(c.connections), `${c.repeats.median_seconds} s`, `± ${c.repeats.spread_seconds} s`])),
      h("div", { class: "note" }, "Malware that calls home does this, and so do update checkers.")] : []),
    ...(f.http.length ? [h("h3", {}, "HTTP requests and their answers"), table(["Frame", "Time (UTC)", "Request", "Server", "Status", "Answer frame", "After"], f.http.map((r) => [String(r.request_frame), (r.request_utc || "").replace("T", " "),
      `${r.method} ${r.url}`, r.server, r.status == null ? (r.answer === "other" ? "not HTTP" : r.answer === "unknown" ? "not in the capture" : "no answer") : String(r.status), r.response_frame == null ? "" : String(r.response_frame), r.seconds == null ? "" : `${r.seconds} s`]))] : []),
    ...(f.dns.length ? [h("h3", {}, "DNS names"), table(["Name", "Type", "Answers", "First frame"], f.dns.map((r) => [r.name, r.type, r.answers.join(", "), String(r.first_frame)]))] : []),
    ...(f.tls.length ? [h("h3", {}, "TLS server names"), table(["Name", "Server", "First frame"], f.tls.map((r) => [r.server_name, r.server, String(r.first_frame)]))] : []),
    h("h3", {}, "Conversations"), table(["From", "To", "Name", "Connections", "Answer", "Payload"], f.conversations.slice(0, 50).map((c) => [c.client, `${c.server}:${c.port}`, c.name || "", String(c.connections), c.answered == null ? "" : c.answered ? "yes" : c.refused ? "refused" : "none", fmtBytes(c.payload_bytes)])), ...cut(f.conversations, 50, "conversations")];
}

function evTrace(f) {
  const list = (name, k) => (f.events[k].length ? [h("h3", {}, `${name} (${f.counts[k]})`), table(["Record", "Time", "Operation", "Path", "Result", "Detail"], f.events[k].slice(0, 100).map((e) => [String(e.record), e.time || "", e.operation, e.path, e.result, e.detail])), ...(f.counts[k] > 100 ? [h("div", { class: "note" }, `The first 100 of ${f.counts[k]} are shown.`)] : [])] : []);
  return [kv([["Records in the CSV", String(f.records)], ["Process", f.process || (f.pid ? "PID " + f.pid : "none chosen")], ["Events of this process", String(f.matched_events)], ["PIDs", Object.keys(f.pids).join(", ") || "none"], ["From / to", f.first_event ? `${f.first_event} to ${f.last_event}` : "none"]]),
    ...(f.matched_events ? [] : [h("h3", {}, "Recorded processes"), table(["Process", "PID", "Events"], f.processes.map((p) => [p.name, p.pid, String(p.events)]))]),
    ...(f.autostart_writes.length ? [h("h3", {}, "Written to a place that starts programs"), table(["Record", "Operation", "Path"], f.autostart_writes.map((e) => [String(e.record), e.operation, e.path]))] : []),
    ...(f.remote_endpoints.length ? [h("h3", {}, "Network addresses"), table(["Remote", "Connection", "Events", "First record"], f.remote_endpoints.map((r) => [r.remote, r.only_attempts ? "only tried" : "yes", String(r.events), String(r.first_record)]))] : []),
    ...list("Files written", "file_writes"), ...list("Files deleted or renamed", "file_deletes_renames"), ...list("Registry", "registry_writes"), ...list("Processes", "processes"), ...list("Network events", "network")];
}

function evDump(f) {
  const m = f.marker;
  return [kv([["PID", f.pid == null ? "not in the dump" : String(f.pid)], ["Main module", f.main_module], ["Architecture", f.architecture], ["Dump made (UTC)", f.dump_time_utc], ["Memory", `${fmtBytes(f.memory_bytes)} in ${f.memory_regions} regions`], ["Modules", String(f.module_count)],
      ...(m ? [["Text you asked for", m.found ? `found at ${m.hits.map((x) => `${x.address} (${x.encoding})`).join(", ")}` : "not found"]] : [])]),
    ...(f.unlisted_images.length ? [h("h3", {}, "Program images that are not in the module list"), table(["Address", "Sections", "Image size", "DLL"], f.unlisted_images.map((x) => [x.address, String(x.sections), fmtBytes(x.image_size), x.dll ? "yes" : "no"]))] : []),
    ...(f.urls.length ? [h("h3", {}, "URLs in memory"), table(["Address", "Value", "Times"], f.urls.map((x) => [x.address, x.value, String(x.count)]))] : []),
    ...(f.ips.length ? [h("h3", {}, "IP-like values in memory"), table(["Address", "Value", "Times"], f.ips.map((x) => [x.address, x.value, String(x.count)]))] : [])];
}

function evText(f) {
  const c = (r, k) => (r[k] ? `${r[k].value} (line ${r[k].line})` : "missing");
  return [table(["Malware", "Process", "PID", "Base address", "Size"], f.records.map((r) => [c(r, "malware_name"), c(r, "process_name"), c(r, "process_id"), c(r, "base_address"), c(r, "size") + (r.size_bytes == null ? "" : `, ${r.size_bytes} bytes`)]))];
}

function Evidence() {
  const mine = SESSIONS[CUR];
  mine.EVFORM = mine.EVFORM || { process: "", pid: "", date: "", utc_offset: "", marker: "" };
  if (!mine.EV && !mine.EVBUSY && !mine.EVERR) setTimeout(() => evidenceCall(mine, "GET", ""), 0);
  const box = (k, label, ph) => h("label", {}, label, h("input", { type: "text", "data-f": "ev:" + k, value: mine.EVFORM[k], placeholder: ph, autocomplete: "off", spellcheck: "false", oninput: (e) => { mine.EVFORM[k] = e.target.value.trim(); } }));
  const pick = h("input", { type: "file", hidden: "", id: "evfile" });
  pick.addEventListener("change", () => {
    if (!pick.files.length) return;
    const fd = new FormData();
    fd.append("file", pick.files[0]);
    for (const [k, v] of Object.entries(mine.EVFORM)) if (v) fd.append(k, v);
    evidenceCall(mine, "POST", "", fd);
  });
  const ev = mine.EV || { items: [], links: [] };
  return [
    h("div", { class: "note" }, "Add what was recorded while this sample ran in an isolated VM: a packet capture (.pcap, .pcapng), a Procmon CSV, a process dump (.dmp), MalConfScan text, strace output or a Speakeasy JSON report. MAMZO reads the recording and keeps only the findings. The verdict light does not change. To run the sample here instead, use the Behavior tab."),
    h("div", { class: "evform" }, box("process", "Process name (trace)", DATA.filename), box("pid", "PID (trace, dump)", "2948"), box("date", "Date (trace)", "2026-12-09"), box("utc_offset", "UTC offset (trace)", "2"), box("marker", "Text to find (dump)", "optional")),
    h("div", { class: "row" }, h("button", { onclick: () => pick.click(), ...(mine.EVBUSY ? { disabled: "" } : {}) }, "Add evidence file"), pick, h("span", { class: "note" }, "Fill the boxes first. To change them, add the same file again.")),
    ...(mine.EVMSG ? [h("div", { class: "status" + (mine.EVERR ? " err" : "") }, mine.EVMSG)] : []),
    ...(ev.links.length ? [h("h3", {}, `Links between sources (${ev.links.length})`), table(["Value", "Seen in", "Meaning"], ev.links.map((l) => [l.value, l.seen.map((s) => `${EV_WHERE[s.where]}: ${s.ref}`).join("\n"), l.meaning]))]
      : ev.items.length ? [h("h3", {}, "Links between sources"), h("div", { class: "note" }, "No value appears in more than one source. That does not mean the recordings are unrelated.")] : []),
    ...ev.items.flatMap((e) => [h("details", { class: "ev", open: "" }, h("summary", {}, `${e.kind_label}: ${e.name}`),
      h("div", { class: "row" }, h("span", { class: "mono" }, `SHA-256 ${e.sha256}`), h("button", { class: "ghost", onclick: () => evidenceCall(mine, "DELETE", "/" + e.id) }, "Remove")),
      ...{ pcap: evPcap, trace: evTrace, dump: evDump, memtext: evText, sandbox: evRun, strace: evRun, speakeasy: evRun }[e.kind](e.findings), ...evNotes(e.findings))]),
  ];
}

// ---- Behavior: the sandbox, ATT&CK with its level of support, what to do, and one time line ----
const LEVEL_WORD = { seen: "seen", can: "can", hint: "hint" };
let BOX = null;  // state of the sandbox, shared by all tabs

async function boxStatus() {
  try { BOX = await json(await fetch("/api/sandbox")); } catch { BOX = { message: "The sandbox state could not be read." }; }
  if (BOX.build === "running") setTimeout(boxStatus, 3000);
  else for (const s of SESSIONS) if (s.RUNWISH) {  // the user asked for a run before the box was ready
    const wish = s.RUNWISH;
    s.RUNWISH = null;
    if (BOX.ready) sendRun(s, wish);
    else { s.EVMSG = "The program was not run. " + (BOX.build === "failed" ? BOX.log || "Building the sandbox failed." : BOX.message); s.EVERR = true; }
  }
  if (ACTIVE === "Behavior" && CUR >= 0) rerenderKeepScroll();
}
// While a program runs: what is happening now, the seconds, and a bar. The bar shows time, not how much of the program is done; that cannot be known.
function RunBar(mine) {
  return h("div", { class: "runbox", role: "status" }, h("div", { class: "spin" }), h("div", { class: "runtext" }, h("b", { id: "runnow" }, ""), h("span", { id: "runwhy" }, "")), h("div", { class: "runbar" }, h("i", { id: "runfill" })));
}
function tickRun() {
  const mine = SESSIONS[CUR], t = mine && (mine.RUNWISH || mine.RUNAT) && document.getElementById("runnow");
  if (!t) return;
  const s = Math.max(0, Math.round((Date.now() - (mine.RUNAT || mine.WISHAT)) / 1000)), max = Number(mine.BOXSEC || 30), fill = document.getElementById("runfill"), why = document.getElementById("runwhy");
  const put = (a, b, w) => { t.textContent = a; why.textContent = b; fill.style.width = w === null ? "" : w + "%"; fill.classList.toggle("flow", w === null); };
  if (mine.RUNWISH) put("Step 1 of 2: getting the sandbox ready", `${s} s. ${(BOX && BOX.build === "running" && BOX.step) || ""} The program runs by itself after that.`, null);
  else if (s <= max) put("Step 2 of 2: the program is running in the sandbox", `${s} s of at most ${max} s. It can end earlier. You can look at other tabs meanwhile.`, Math.min(100, 100 * s / max));
  else put("Step 2 of 2: reading what was recorded", `${s} s. This is the last part.`, null);
}
setInterval(tickRun, 500);
const isRun = (e) => ["sandbox", "strace", "speakeasy"].includes(e.kind);
const cutShort = (e) => (e.findings.notes || []).some((n) => /stopped early|was stopped|was killed/.test(n));
function RunDone(mine) {
  const run = ((mine.EV || {}).items || []).filter(isRun);
  if (!run.length || mine.RUNAT || mine.RUNWISH) return [];
  if (run.every((e) => e.findings.how === "did not start")) return [h("div", { class: "rundone cut" }, h("b", {}, "The program did not start"), h("span", {}, run[0].findings.notes[0] || ""))];
  const n = run.reduce((a, e) => a + e.findings.events.length, 0), cut = run.some(cutShort);
  return [h("div", { class: "rundone" + (cut ? " cut" : "") }, h("b", {}, cut ? "Finished, but the result is incomplete" : "Finished"),
    h("span", {}, (mine.RUNTOOK ? `It took ${mine.RUNTOOK} s. ` : "") + `${n} kind${n === 1 ? "" : "s"} of action recorded. ` + (cut ? "The program was cut off before it ended, so what it does later is not in this list. An empty list here does not mean that the file is harmless." : "The program ended by itself.")))];
}
async function sendRun(mine, wish) {
  mine.RUNAT = Date.now(); mine.RUNTOOK = null;
  const fd = new FormData();
  fd.append("seconds", wish.seconds); fd.append("confirm", "true"); fd.append("isolated_vm", wish.vm ? "true" : "false");
  await evidenceCall(mine, "POST", "", fd, `/api/analysis/${mine.id}/sandbox`);
  if (!mine.EVERR) mine.RUNTOOK = Math.max(1, Math.round((Date.now() - mine.RUNAT) / 1000));
  mine.RUNAT = null;
  if (SESSIONS[CUR] === mine) { drawTabs(); if (["Behavior", "Overview"].includes(ACTIVE)) rerenderKeepScroll(); }
}
// One press does everything: open Docker Desktop, build the box the first time, run the sample.
async function askRun(mine, vm) {
  const wish = { seconds: mine.BOXSEC || "30", vm: !!vm };
  mine.EVMSG = null; mine.EVERR = false;
  if (BOX && BOX.ready && BOX.running) return sendRun(mine, wish);
  mine.RUNWISH = wish; mine.WISHAT = Date.now();
  try {
    const r = await fetch("/api/sandbox/prepare", { method: "POST" });
    if (!r.ok) { mine.RUNWISH = null; mine.EVMSG = await detail(r); mine.EVERR = true; }
  } catch { mine.RUNWISH = null; mine.EVMSG = NODEAD; mine.EVERR = true; }
  boxStatus();
}

function evRun(f) {
  const step = f.how === "emulated";
  return [kv([["How", `${f.how} (${f.engine})`], ...(f.arch ? [["Processor", f.arch]] : []), ...(f.instructions == null ? [] : [["Instructions", String(f.instructions)]]), ...(f.exit_code == null ? [] : [["Exit code", String(f.exit_code)]]), ["Events", String(f.events.length)]]),
    ...(f.events.length ? [h("h3", {}, "What it did, in order"), table([step ? "Step" : "Line", "Action", "Target", "Detail"], f.events.slice(0, 300).map((e) => [String(e.ref), e.act + (e.times > 1 ? ` (${e.times} times)` : ""), e.target, [e.origin ? `in ${e.origin}, called by the emulator` : "", e.detail, e.failed ? `failed: ${e.failed}` : ""].filter(Boolean).join(", ")])), ...cut(f.events, 300, "events")] : []),
    ...(f.indicators.length ? [h("h3", {}, "Addresses and names"), table(["Value", "Type", "Seen", "Written in the file"], f.indicators.map((x) => [x.value, x.type, x.seen === "used" ? "used by the program" : "text in memory", x.in_file == null ? "not known" : x.in_file ? "yes" : "NO"]))] : []),
    ...(f.odd_memory.length ? [h("h3", {}, "Unusual memory"), table(["Region", "Rights", "From", "Holds a program"], f.odd_memory.map((x) => [x.region, x.rights, x.from, x.program_header ? "yes" : ""]))] : []),
    ...(f.files_left.length ? [h("h3", {}, "Files it left"), table(["File", "Size", "SHA-256"], f.files_left.map((x) => [x.path + (x.changed ? " (the sample itself, changed)" : ""), fmtBytes(x.size), x.sha256]))] : []),
    ...(f.output ? [h("h3", {}, "What it printed"), h("pre", {}, f.output)] : [])];
}

// The same request from the Overview. Where a confirmation is needed, the Behavior tab asks for it.
function DynamicButton() {
  const mine = SESSIONS[CUR], t = DATA.detected_type;
  if ((t !== "pe" && t !== "elf") || (mine.BEH && mine.BEH.dynamic)) return [];
  return [h("div", { class: "row" }, h("button", { ...(mine.EVBUSY || mine.RUNWISH ? { disabled: "" } : {}), onclick: async () => {
    ACTIVE = "Behavior"; render(); openPage("result");
    await boxStatus();
    if (mine.RUNWISH || mine.EVBUSY || !(BOX.ready || BOX.running || BOX.can_start) || (t === "elf" && BOX.running && !BOX.own_vm)) return;
    askRun(mine, false);
  } }, mine.RUNAT || mine.RUNWISH ? "Running…" : "Run dynamic analysis"), h("span", { class: "note" }, mine.RUNAT || mine.RUNWISH ? "The progress is in the Behavior tab." : "Runs the program in a closed Docker container and lists what it does."))];
}

function SandboxPanel(mine) {
  const t = DATA.detected_type, win = t === "pe";
  if (!BOX) { BOX = {}; boxStatus(); }
  const s = BOX, waiting = !!mine.RUNWISH, busy = !!mine.EVBUSY || waiting;
  const out = [h("h3", {}, "Dynamic analysis")];
  if (t !== "pe" && t !== "elf") return [...out, h("div", { class: "note" }, "Only a single Windows or Linux program can run. Take it out of the archive and open it as its own file.")];
  mine.BOXSEC = mine.BOXSEC || "30";
  const sel = h("select", { ...(busy ? { disabled: "" } : {}), onchange: (e) => { mine.BOXSEC = e.target.value; } }, ["15", "30", "60", "120"].map((x) => h("option", { value: x, ...(x === mine.BOXSEC ? { selected: "" } : {}) }, `${x} seconds`)));
  const needVm = s.running && !s.own_vm;
  const vm = h("input", { type: "checkbox" });
  const can = s.ready || s.running || s.can_start;
  if (s.docker === undefined || can) out.push(h("div", { class: "row" }, h("button", { ...(busy || !can ? { disabled: "" } : {}), onclick: () => {
    if (needVm && !win && !vm.checked) { mine.EVMSG = "On a Linux computer the container shares the kernel of this machine. Tick the box only if this computer is an isolated VM."; mine.EVERR = true; return rerenderKeepScroll(); }
    askRun(mine, vm.checked);
  } }, busy ? "Running…" : "Run dynamic analysis"), "for at most", sel, ...(needVm ? [h("label", { class: "sw" }, vm, "This computer is an isolated VM with a snapshot" + (win ? " (otherwise the program only runs in a simulator, which sees less)" : ""))] : [])));
  else out.push(h("div", { class: "row" }, h("span", {}, s.message || "Docker was not found."), h("button", { class: "ghost", onclick: boxStatus }, "Check again")));
  if (waiting || mine.RUNAT) out.push(RunBar(mine));
  else out.push(...RunDone(mine));
  out.push(h("div", { class: "note" }, (win ? (needVm ? "With the box ticked, the Windows program really runs in a Docker container, under Wine. Without it, a simulator (Speakeasy) is used, also in a container." : "The Windows program really runs in a Docker container, under Wine. When Wine cannot run it, a simulator (Speakeasy) is used.") : "The Linux program really runs in a Docker container, under strace.")
    + " The container has no network, no folder of this computer, no privileges, 1 GB of memory, and is deleted afterwards. A program can notice a sandbox and stay quiet." + (can && !s.ready ? " The first run builds the sandbox (about 500 MB, once)." : "")));
  return out;
}

function Behavior() {
  const mine = SESSIONS[CUR];
  if (!mine.EV && !mine.EVBUSY && !mine.EVERR) setTimeout(() => evidenceCall(mine, "GET", ""), 0);
  setTimeout(tickRun, 0);
  const top = [...SandboxPanel(mine), ...(mine.EVMSG && !mine.RUNAT ? [h("div", { class: "status" + (mine.EVERR ? " err" : "") }, mine.EVMSG)] : [])];
  if (!mine.BEH) {
    mine.BEH = "loading";
    fetch(`/api/analysis/${mine.id}/behavior`).then(async (r) => { mine.BEH = r.ok ? await json(r) : { error: await detail(r) }; }).catch(() => { mine.BEH = { error: "Request failed" }; })
      .finally(() => { if (SESSIONS[CUR] === mine) rerenderKeepScroll(); });
  }
  const b = mine.BEH;
  if (b === "loading") return [...top, h("div", { class: "note" }, "Reading the code and putting the findings together…")];
  if (b.error) return [...top, h("div", { class: "note" }, b.error), retry(() => { mine.BEH = null; rerenderKeepScroll(); })];
  const run = ((mine.EV || {}).items || []).filter(isRun);
  return [...top, ...alarmBlock(b),
    h("h3", {}, `ATT&CK techniques: ${b.counts.seen} seen, ${b.counts.can} can, ${b.counts.hint} hint`),
    b.techniques.length ? table(["Level", "Technique", "Why"], b.techniques.map((t) => [h("span", { class: "tag lv-" + t.level }, LEVEL_WORD[t.level]), `${t.id}\n${t.name}`, t.evidence.slice(0, 4).map((e) => `${LEVEL_WORD[e.level]}, ${e.source}: ${e.text}`).join("\n")])) : h("div", {}, "none"),
    h("div", { class: "note" }, b.meaning + (b.dynamic ? "" : " Nothing was run or recorded yet, so nothing can be \"seen\".")),
    ...(b.hidden.length ? [h("h3", {}, "Not written in the file"), table(["Value", "Where", "Reference"], b.hidden.map((x) => [x.value, x.where, x.ref])), h("div", { class: "note" }, "A scan of the file alone would miss these. Text that is only in memory can also come from a library.")] : []),
    ...(b.actions.now.length ? [h("h3", {}, "Do now"), h("ul", {}, b.actions.now.map((x) => h("li", {}, x)))] : []),
    ...(b.actions.watch.length ? [h("h3", {}, "Watch for"), h("ul", {}, b.actions.watch.map((x) => h("li", {}, x)))] : []),
    ...run.flatMap((e) => [h("details", { class: "ev", open: "" }, h("summary", {}, `${e.kind_label}`), ...evRun(e.findings), ...evNotes(e.findings))]),
    ...(b.timeline.length ? [h("h3", {}, `Time line, UTC (${b.timeline_total})`), table(["Time", "Source", "What", "Target", "Reference"], b.timeline.slice(0, 300).map((r) => [r.time.replace("T", " "), r.source, r.what + (r.times > 1 ? ` (${r.times} times)` : ""), r.target, r.ref])), ...cut(b.timeline, 300, "entries"),
      h("div", { class: "note" }, "Clocks of different machines can differ. A Procmon file is in this line only when its date and time zone were given.")] : []),
  ];
}

function CodeMap() {
  const mine = SESSIONS[CUR];
  if (!mine.CODE) {
    mine.CODE = "loading";
    fetch(`/api/analysis/${mine.id}/code`).then(async (r) => { mine.CODE = r.ok ? await json(r) : { supported: false, failed: true, reason: await detail(r) }; }).catch(() => { mine.CODE = { supported: false, failed: true, reason: "Request failed" }; })
      .finally(() => { if (SESSIONS[CUR] === mine && ACTIVE === "Disassembly") rerenderKeepScroll(); });
  }
  const c = mine.CODE;
  if (c === "loading") return [h("div", { class: "note" }, "Reading the code…")];
  if (!c.supported) return [h("h3", {}, "Code map"), h("div", { class: "note" }, c.reason), ...(c.failed ? [retry(() => { mine.CODE = null; render(); })] : [])];
  return [h("h3", {}, "Code map"), kv([["Instructions read", String(c.instructions)], ["Functions found", String(c.functions)]]),
    ...(c.read_first.length ? [h("h3", {}, "Read these functions first"), table(["Function at", "It uses"], c.read_first.map((r) => [r.address, r.uses.join(", ")]))] : []),
    ...(c.call_sites.length ? [h("h3", {}, "Where interesting functions are called"), table(["Function", "Calls", "Places (inside function)", "Why it matters"], c.call_sites.map((s) => [s.function, String(s.calls), s.places.map((p) => p.address + (p.inside ? ` (${p.inside})` : "")).join(", "), s.note]))] : []),
    ...(c.decode_loops.length ? [h("h3", {}, "Loops that may decode data"), table(["Loop at", "XOR at", "Key"], c.decode_loops.map((l) => [l.address, l.xor_at, l.key]))] : []),
    ...(c.stack_text.length ? [h("h3", {}, "Text built piece by piece in memory"), table(["At", "Text"], c.stack_text.map((x) => [x.address, x.text]))] : []),
    ...(c.tricks.length ? [h("h3", {}, "Instructions that read the clock, the CPU or system tables (also in normal programs)"), table(["At", "Instruction"], c.tricks.map((x) => [x.address, x.instruction]))] : []),
    h("div", { class: "note" }, c.note)];
}

function Elf(e) {
  if (e.parse_error) return [h("div", { class: "status err" }, "ELF parse error: " + e.parse_error)];
  return [h("h3", {}, "ELF header"), kv([["Bits", String(e.bits)], ["Machine", e.machine], ["Type", e.type], ["Entry point", e.entry_point], ["Linked", e.linked], ["Interpreter", e.interpreter || "none"], ["Symbols removed", e.stripped ? "yes" : "no"], ["Libraries", e.libraries], ["Attached behind the end", e.overlay && e.overlay.present ? `${fmtBytes(e.overlay.size)} at ${e.overlay.offset}${e.overlay.looks_like ? ", begins like a " + e.overlay.looks_like : ""}` : "nothing"]]),
    ...(e.anomalies.length ? [h("h3", {}, "Header anomalies"), table(["Type", "Detail"], e.anomalies.map((a) => [a.type, a.detail]))] : []),
    h("h3", {}, "Loaded parts"), table(["Address", "In the file", "In memory", "Rights", "Entropy"], e.segments.map((s) => [s.address, fmtBytes(s.file_size), fmtBytes(s.memory_size), s.rights, s.entropy == null ? "" : String(s.entropy)])),
    ...(e.sections.length ? [h("h3", {}, "Sections"), table(["Name", "Address", "Size", "Entropy", "Flags"], e.sections.map((s) => [s.name, s.address, fmtBytes(s.size), s.entropy == null ? "" : String(s.entropy), (s.executable ? "X " : "") + (s.writable ? "W" : "")]))] : [])];
}

// A picker for one file and a request with it. `keep` is where the answer is stored in the tab.
function askWithFile(label, field, url, keep, tab, cls) {
  const mine = SESSIONS[CUR];
  const inp = h("input", { type: "file", hidden: "" });
  inp.addEventListener("change", () => { if (inp.files.length) { const fd = new FormData(); fd.append(field, inp.files[0]); askApi(mine, url, fd, keep, tab); } });
  return [h("button", { ...(cls ? { class: cls } : {}), onclick: () => inp.click() }, label), inp];
}
async function askApi(mine, url, fd, keep, tab) {
  const n = mine[keep + "N"] = (mine[keep + "N"] || 0) + 1;
  let got;
  mine[keep] = "loading";
  const redraw = () => { if (SESSIONS[CUR] === mine && ACTIVE === tab) rerenderKeepScroll(); };
  redraw();
  try { const r = await fetch(url, { method: "POST", body: fd }); got = r.ok ? await json(r) : { error: String(await detail(r)) }; } catch { got = { error: NODEAD }; }
  if (n !== mine[keep + "N"]) return;  // a newer request took its place
  mine[keep] = got;
  redraw();
}

function YaraScan() {
  const mine = SESSIONS[CUR], y = mine.YS, url = `/api/analysis/${mine.id}/yara/scan`;
  return [h("h3", {}, "Scan this file with YARA rules"),
    h("div", { class: "row" }, h("button", { onclick: () => askApi(mine, url, new FormData(), "YS", "YARA") }, "Use MAMZO's rules"), ...askWithFile("Use my rule file…", "rules", url, "YS", "YARA", "ghost")),
    ...(!y ? [] : y === "loading" ? [h("div", { class: "note" }, "Scanning…")] : y.error ? [h("div", { class: "status err" }, y.error)]
      : [...(y.not_scanned ? [h("div", { class: "status err" }, y.not_scanned)] : []), h("div", {}, `${y.matches.length} of ${y.rules} rules match (${y.source}).`), ...(y.matches.length ? [table(["Rule", "Tags", "Found at"], y.matches.map((m) => [m.rule + (m.description ? "\n" + m.description : ""), m.tags.join(", "), m.places.map((p) => `${p.offset} ${p.name}: ${p.text}`).join("\n")])), ...(y.more ? [h("div", { class: "note" }, `${y.more} more rule(s) match and are not listed.`)] : [])] : []), h("div", { class: "note" }, y.note)]),
    h("h3", {}, "Draft rule made from this file")];
}

function CompareOriginal() {
  const mine = SESSIONS[CUR], c = mine.ORIG;
  return [h("h3", {}, "Compare with a trusted original"), h("div", { class: "note" }, "For a known installer or library that may have been altered: choose the same version from the maker's own site. It is read in memory and not kept."),
    h("div", { class: "row" }, ...askWithFile("Choose the original…", "file", `/api/analysis/${mine.id}/compare-original`, "ORIG", "Similar")),
    ...(!c ? [] : c === "loading" ? [h("div", { class: "note" }, "Comparing…")] : c.error ? [h("div", { class: "status err" }, c.error)]
      : [h("div", {}, c.summary), ...(c.changes.length ? [table(["", "What", "Detail"], c.changes.map((x) => [x.notable ? "look" : "", x.what, x.detail]))] : []), kv([["Original SHA-256", c.trusted_sha256]])])];
}

async function saveCsv(id) {
  try {
    const r = await fetch(`/api/analysis/${id}/iocs.csv`);
    if (!r.ok) return status(`Could not make the CSV: ${await detail(r)}`, true);
    const text = "\ufeff" + await r.text(), name = `mamzo_iocs_${id.slice(0, 8)}.csv`;
    if (window.pywebview && window.pywebview.api && window.pywebview.api.save_text) { await window.pywebview.api.save_text(name, text).then((x) => status(x.saved ? "Saved to " + x.path : "")); return; }
    const a = h("a", { href: URL.createObjectURL(new Blob([text], { type: "text/csv" })), download: name });
    a.click();
    status(downloaded(name));
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  } catch { status("Could not make the CSV: request did not complete.", true); }
}
