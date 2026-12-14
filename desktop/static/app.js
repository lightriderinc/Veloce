"use strict";

const params = new URLSearchParams(window.location.search);
const token = params.get("token") || sessionStorage.getItem("veloce-token") || "";
if (token) sessionStorage.setItem("veloce-token", token);
history.replaceState({}, "", "/");

let overviewTimer = null;
let lastReportStamp = null;
let kexRunning = false;

const byId = (id) => document.getElementById(id);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function api(path, options = {}) {
  const headers = Object.assign({"X-Veloce-Token": token}, options.headers || {});
  if (options.body) headers["Content-Type"] = "application/json";
  const response = await fetch(path, Object.assign({}, options, {headers}));
  const payload = await response.json().catch(() => ({error: "Invalid local response"}));
  if (!response.ok) throw new Error(payload.error || `Request failed (${response.status})`);
  return payload;
}

let toastTimer = null;

function showToast(message, tone = "error") {
  const toast = byId("toast");
  toast.textContent = message;
  toast.classList.remove("hidden", "error", "success", "info");
  toast.classList.add(tone);
  if (toastTimer) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => toast.classList.add("hidden"), 6500);
}

function setText(id, value) {
  byId(id).textContent = value === undefined || value === null || value === "" ? "—" : String(value);
}

function setValueState(id, state) {
  const element = byId(id);
  element.classList.remove("value-good", "value-bad", "value-warn");
  if (state) element.classList.add(`value-${state}`);
}

const PAGE_TITLES = {
  dashboard: "Dashboard",
  qsearch: "qSearch",
  kex: "Key exchange",
};

function switchPage(page) {
  document.querySelectorAll(".page").forEach((item) => item.classList.toggle("active", item.id === `${page}-page`));
  document.querySelectorAll(".nav-item").forEach((item) => item.classList.toggle("active", item.dataset.page === page));
  setText("page-title", PAGE_TITLES[page] || page);
  if (page === "dashboard") refreshFips();
}

function addRecordRow(list, label, value) {
  const row = document.createElement("div");
  const term = document.createElement("dt");
  const detail = document.createElement("dd");
  term.textContent = label;
  detail.textContent = value || "Not available";
  row.append(term, detail);
  list.append(row);
}

// Dashboard (spec 6.3): one status line, then one row per thing the reader
// must know. Hashes and file names are under Details.
let lastSelfTest = "";
let thisComputer = "";

function addStatusRow(list, title, sub, value, state) {
  const row = document.createElement("li");
  row.className = "status-row";
  const dot = document.createElement("span");
  dot.className = `status-dot ${state || ""}`;
  const copy = document.createElement("div");
  const heading = document.createElement("strong");
  heading.className = "row-title";
  heading.textContent = title;
  copy.append(heading);
  if (sub) {
    const line = document.createElement("span");
    line.className = "row-sub";
    line.textContent = sub;
    copy.append(line);
  }
  const result = document.createElement("span");
  result.className = `row-value ${state === "good" || state === "bad" ? `value-${state}` : ""}`;
  result.textContent = value;
  row.append(dot, copy, result);
  list.append(row);
}

function renderFips(snapshot) {
  const live = snapshot.live === true;
  const approved = live && snapshot.approved_mode === true;
  const livePill = document.querySelector(".live-pill");
  livePill.classList.toggle("live", approved);
  livePill.classList.toggle("failed", live && !approved);
  setText("live-label", live ? (approved ? "Agent healthy" : "Agent degraded") : "Agent unavailable");

  const status = snapshot.status || {};
  const version = snapshot.version || {};
  const record = snapshot.fips_record || {};
  const items = Array.isArray((snapshot.validation || {}).items) ? snapshot.validation.items : [];
  const find = (name) => items.find((i) => i.item === name) || {};
  const mod = find("fips_module");
  const certificate = version.fips_certificate || record.fips_certificate || "";
  const moduleVersion = version.fips_module_version || record.fips_module_version || "";

  const moduleOk = live && mod.status_code === 0 && mod.sha256_verified_before_load === true;
  const entropyOk = live && (status.entropy || {}).healthy === true;
  const pqcOk = live && String(status.pqc_provider || "").includes("passed");
  const allOk = approved && moduleOk && entropyOk && pqcOk;

  const glyph = byId("status-glyph");
  glyph.className = `status-glyph ${approved ? (allOk ? "good" : "warn") : (live ? "bad" : "")}`;
  glyph.textContent = approved ? (allOk ? "✓" : "!") : (live ? "✕" : "!");
  setText("status-title", live ? (approved ? "FIPS mode is on" : "FIPS mode is off") : "Veloce agent is not running");
  // A raw agent error ("veloce: cannot connect ...") goes to Details.
  const agentError = !live && String(snapshot.message || "").startsWith("veloce") ? snapshot.message : "";
  setText("status-detail", live
    ? (approved ? (allOk ? "All checks passed." : "Review the items below.") : `Runtime state: ${snapshot.state}`)
    : (agentError ? "The agent on this computer did not answer." : snapshot.message));

  const list = byId("status-list");
  list.replaceChildren();
  const state = (ok) => (live ? (ok ? "good" : "bad") : "");
  const word = (ok, pass) => (live ? (ok ? pass : "Failed") : "Not available");
  addStatusRow(list, "FIPS module",
    [moduleVersion && `wolfCrypt ${moduleVersion}`, certificate && `certificate ${certificate}`].filter(Boolean).join(" · "),
    word(moduleOk, "Verified"), state(moduleOk));
  addStatusRow(list, "Entropy", "", word(entropyOk, "Healthy"), state(entropyOk));
  addStatusRow(list, "Post-quantum algorithms", "ML-KEM-768 · ML-DSA-65", word(pqcOk, "Ready"), state(pqcOk));
  if (live) {
    // The computer the agent runs on, not the one the module was built on.
    addStatusRow(list, "Operating environment", thisComputer || record.operating_environment || "",
      `Compare with certificate ${certificate || "#4718"}`, "");
  }

  const recordList = byId("module-record");
  recordList.replaceChildren();
  addRecordRow(recordList, "Library", record.library || mod.library);
  addRecordRow(recordList, "SHA-256", record.sha256 || mod.sha256);
  addRecordRow(recordList, "Module built on", record.operating_environment);
  addRecordRow(recordList, "PQC boundary", (snapshot.pqc_record || {}).pqc_inside_fips_boundary === true ? "Inside the FIPS boundary" : `Outside the FIPS boundary of certificate ${certificate || "#4718"}`);
  if (lastSelfTest) addRecordRow(recordList, "Self-tests", lastSelfTest);
  if (agentError) addRecordRow(recordList, "Agent", agentError);
}

let fipsRefreshing = false;

async function refreshFips() {
  if (fipsRefreshing) return;
  fipsRefreshing = true;
  try {
    renderFips(await api("/api/fips"));
    await refreshCloud();
  } catch (error) {
    showToast(error.message);
  } finally {
    fipsRefreshing = false;
  }
}

async function runSelfTests() {
  const button = byId("run-self-test");
  button.disabled = true;
  button.textContent = "Running…";
  try {
    const response = await api("/api/fips/self-test", {method: "POST", body: "{}"});
    const result = response.result || response;
    const passed = ["casts", "entropy_health", "pqc_self_test"].every((name) => String(result[name] || "").startsWith("pass"));
    lastSelfTest = `${passed ? "Passed" : "Failed"} at ${new Date().toLocaleTimeString()}`;
    byId("self-test-output").classList.remove("hidden");
    setText("self-test-output", JSON.stringify(result, null, 2));
    showToast(passed ? "Self-tests passed." : "Self-tests failed. See Details.", passed ? "success" : "error");
    await refreshFips();
  } catch (error) {
    showToast(error.message);
  } finally {
    button.disabled = false;
    button.textContent = "Run self-tests";
  }
}

function formatAge(unixSeconds) {
  if (!unixSeconds || unixSeconds <= 0) return "";
  const seconds = Math.max(0, Math.round(Date.now() / 1000 - unixSeconds));
  if (seconds < 60) return `${seconds} s ago`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} min ago`;
  return `${Math.round(seconds / 3600)} h ago`;
}

function setFlowState(id, label, state) {
  const element = byId(id);
  element.textContent = label;
  element.classList.remove("good", "warn", "bad", "off");
  if (state) element.classList.add(state);
}

// Cloud entropy switch (dashboard): one state line, no source detail.
function renderCloud(snapshot) {
  const cloud = (snapshot.providers || []).find((p) => p.name === "cloud-entropy-mixin") || {};
  const live = snapshot.live === true;
  const on = live && cloud.state === "on";
  const mixed = Number(cloud.packets_mixed || 0);
  const toggle = byId("mixin-toggle");
  toggle.checked = on;
  toggle.disabled = !live;
  let detail = "Optional input from Lightrider EMS";
  let dot = "off";
  if (!live) detail = "Not available";
  else if (on && cloud.last_error) { detail = mixed > 0 ? `Retrying: ${cloud.last_error}` : `Problem: ${cloud.last_error}`; dot = "bad"; }
  else if (on && mixed > 0) { detail = `Connected, last packet ${formatAge(cloud.last_mixin_unix)}`; dot = "good"; }
  else if (on) { detail = "Connecting"; dot = ""; }
  setText("mixin-detail", detail);
  byId("mixin-dot").className = `status-dot ${dot}`;
}

async function refreshCloud() {
  try {
    renderCloud(await api("/api/entropy"));
  } catch (error) {
    showToast(error.message);
  }
}

async function toggleMixin() {
  const toggle = byId("mixin-toggle");
  toggle.disabled = true;
  try {
    await api("/api/entropy/mixin", {method: "POST", body: JSON.stringify({enabled: toggle.checked})});
    showToast(toggle.checked ? "Cloud entropy on." : "Cloud entropy off.", "success");
  } catch (error) {
    toggle.checked = !toggle.checked;
    showToast(error.message);
  } finally {
    toggle.disabled = false;
    await refreshCloud();
  }
}

function classificationClass(value) {
  if (value === "quantum-vulnerable") return "vulnerable";
  if (value === "pqc-ready" || value === "quantum-safe") return "ready";
  return "context";
}

function cell(text, className) {
  const td = document.createElement("td");
  td.textContent = text;
  if (className) td.className = className;
  return td;
}

function chipCell(text, className) {
  const td = document.createElement("td");
  const chip = document.createElement("span");
  chip.className = className;
  chip.textContent = text;
  td.append(chip);
  return td;
}

function priorityCell(priority) {
  const known = ["P1", "P2", "P3"].includes(priority);
  return chipCell(known ? priority : "—", `priority ${known ? priority.toLowerCase() : "none"}`);
}

function noteItem(title, detail) {
  const item = document.createElement("li");
  const heading = document.createElement("span"); heading.className = "note-title"; heading.textContent = title;
  item.append(heading);
  if (detail) { const text = document.createElement("span"); text.className = "note-detail"; text.textContent = detail; item.append(text); }
  return item;
}

function renderLicense(license) {
  const enabled = license.qsearch_enabled === true;
  byId("license-locked").classList.toggle("hidden", enabled);
  byId("qsearch-active").classList.toggle("hidden", !enabled);
  if (!enabled) {
    setText("license-message", license.message);
    return;
  }
  setFlowState("license-state", license.state === "active" ? "API key active" : "API key active, offline",
    license.state === "active" ? "good" : "warn");
  const checked = license.validated_unix ? `confirmed ${formatAge(license.validated_unix)}` : "";
  setText("license-detail", [`Key ${license.key_hint}`, checked].filter(Boolean).join(" · "));
}

function renderFolders(folders, skipped = [], auto = null) {
  const list = byId("watch-folders");
  list.replaceChildren();
  const host = document.createElement("li");
  const hostPath = document.createElement("span"); hostPath.className = "folder-path"; hostPath.textContent = "This computer";
  const hostKind = document.createElement("span"); hostKind.className = "folder-kind"; hostKind.textContent = "Libraries, certificates, SSH and TLS configuration, processes";
  host.append(hostPath, hostKind);
  list.append(host);
  folders.forEach((folder) => {
    const item = document.createElement("li");
    const path = document.createElement("span"); path.className = "folder-path"; path.textContent = folder;
    const remove = document.createElement("button"); remove.className = "quiet-button inline"; remove.textContent = "Remove";
    remove.addEventListener("click", () => changeFolder("remove", folder));
    item.append(path, remove);
    list.append(item);
  });
  skipped.forEach((folder) => {
    const item = document.createElement("li");
    item.className = "skipped";
    const path = document.createElement("span"); path.className = "folder-path"; path.textContent = folder;
    const end = document.createElement("span"); end.className = "endpoint-end";
    const tag = document.createElement("span"); tag.className = "flow-state off"; tag.textContent = "Skipped";
    const remove = document.createElement("button"); remove.className = "quiet-button inline"; remove.textContent = "Remove";
    remove.addEventListener("click", () => changeFolder("remove", folder, "skip"));
    end.append(tag, remove);
    item.append(path, end);
    list.append(item);
  });
  // Skipped by qSearch itself: Veloce's own folders and earlier reports.
  const item = document.createElement("li");
  item.className = "auto-skip";
  const label = document.createElement("span"); label.className = "folder-path auto-skip-label";
  const title = document.createElement("span"); title.textContent = "Veloce's own folders and earlier reports";
  const detail = document.createElement("small");
  const parts = [];
  if (auto && auto.veloce) parts.push(`${auto.veloce} Veloce folder${auto.veloce === 1 ? "" : "s"}`);
  if (auto && auto.reports) parts.push(`${auto.reports} report folder${auto.reports === 1 ? "" : "s"}`);
  if (auto && auto.report_files) parts.push(`${auto.report_files} saved report${auto.report_files === 1 ? "" : "s"} or CBOM${auto.report_files === 1 ? "" : "s"}`);
  detail.textContent = parts.length ? `Last scan: ${parts.join(", ")}` : "";
  // Which Veloce folders: shown on hover.
  if (auto && auto.veloce_paths && auto.veloce_paths.length) label.title = auto.veloce_paths.join("\n");
  label.append(title, detail);
  const tag = document.createElement("span"); tag.className = "flow-state off"; tag.textContent = "Skipped automatically";
  item.append(label, tag);
  list.append(item);
}

function renderDiscovery(discovery, result, available) {
  const running = discovery.state === "running";
  byId("scan-progress").classList.toggle("hidden", !running);
  setText("scan-progress-label", discovery.trigger === "background" ? "A scheduled scan is running" : "qSearch is scanning");
  byId("stop-scan").disabled = false;
  byId("rescan").disabled = running || !available;
  byId("open-report").disabled = !result;
  let status = "The first scan starts when the API key is active.";
  if (!available) status = "qSearch is not included in this build.";
  else if (running) status = discovery.trigger === "background" ? "A scheduled scan is running in the background." : "Scanning now.";
  else if (discovery.state === "failed") status = `The last run failed: ${discovery.error}`;
  else if (discovery.state === "stopped") status = "Scan stopped.";
  else if (result) status = `Last scan ${formatAge(result.generated_unix) || "just now"}.`;
  if ((discovery.skipped_folders || []).length) status += ` Not found: ${discovery.skipped_folders.join(", ")}.`;
  setText("discovery-status", status);
}

// Scan schedule: the client sets how often discovery repeats. Fields the
// client is editing are not overwritten by the periodic refresh.
let scheduleDirty = false;
let savedSchedule = null;

function renderSchedule(schedule) {
  if (!schedule) return;
  savedSchedule = schedule;
  const fields = [byId("schedule-every"), byId("schedule-unit")];
  byId("schedule-enabled").checked = schedule.enabled === true;
  if (!scheduleDirty) {
    fields[0].value = schedule.every;
    fields[1].value = schedule.unit;
  }
  fields.forEach((field) => { field.disabled = !schedule.enabled; });
  byId("schedule-save").disabled = !schedule.enabled || !scheduleDirty;
  let next = "Scan now only";
  if (schedule.enabled) {
    const due = schedule.next_due_unix * 1000;
    next = !due ? "Soon" : (due <= Date.now() ? "Now" : formatWhen(schedule.next_due_unix));
    if (schedule.catch_up_unix) next += " (catching up a scan missed while the computer was off or asleep)";
  }
  setText("schedule-next", next);
  // Background task (Windows Task Scheduler, systemd, launchd): scans while
  // Veloce is closed.
  const bg = schedule.background || {};
  if (!schedule.enabled) setFlowState("schedule-background", "Off", "off");
  else if (bg.registered) setFlowState("schedule-background", bg.mechanism || "Registered", "good");
  else if (!bg.chosen) setFlowState("schedule-background", "Only while Veloce is open", "warn");
  else setFlowState("schedule-background", "Not registered", "bad");
  const last = schedule.last_completed_unix;
  let lastText = last ? `${formatWhen(last)}${schedule.last_trigger && !schedule.last_outcome ? ` (${TRIGGER_TEXT[schedule.last_trigger] || schedule.last_trigger})` : ""}` : "Not yet";
  if (schedule.last_outcome) lastText += ` · ${schedule.last_outcome} at ${formatWhen(schedule.last_attempt_unix)}`;
  setText("schedule-last", lastText);
  // Waking for scans: Windows only, and only with the background task.
  byId("wake-row").classList.toggle("hidden", !schedule.wake_supported);
  const wake = byId("schedule-wake");
  wake.checked = schedule.wake === true;
  wake.disabled = !schedule.enabled;
  let note;
  if (!schedule.enabled) note = "Automatic scans are off. Use Scan now, or switch on to scan in the background, also while Veloce is closed.";
  else if (bg.registered) note = `${bg.mechanism || "The background task"} runs the scans, also while Veloce is closed (while you are signed in). ` +
    (bg.wake ? "A sleeping computer is woken for the scan when it is plugged in; " : "") +
    "a scan missed while the computer was off or asleep runs 10 minutes after it is back.";
  else if (!bg.chosen) note = "Save an interval to also scan while Veloce is closed.";
  else note = bg.detail || "The background task is not registered; scans run while Veloce is open.";
  note += " Each scan is a dated report folder.";
  const keep = byId("keep-reports");
  if (document.activeElement !== keep) keep.value = schedule.keep_reports || 10;
  const mb = schedule.report_bytes ? schedule.report_bytes / 1048576 : 0;
  setText("keep-size", mb ? `about ${mb < 10 ? mb.toFixed(1) : Math.round(mb)} MB each, ${Math.round(mb * (schedule.keep_reports || 10))} MB in all` : "");
  if (schedule.last_error) note += ` Last error: ${schedule.last_error}`;
  setText("schedule-note", note);
}

async function postSchedule(enabled, every, unit, message) {
  try {
    const schedule = await api("/api/qsearch/schedule", {method: "POST", body: JSON.stringify({enabled, every, unit})});
    scheduleDirty = false;
    renderSchedule(schedule);
    showToast(message, "success");
  } catch (error) {
    renderSchedule(savedSchedule);
    showToast(error.message);
  }
  await refreshOverview();
}

// The switch keeps the stored interval; only Save changes it.
async function toggleWake() {
  const enabled = byId("schedule-wake").checked;
  try {
    renderSchedule(await api("/api/qsearch/wake", {method: "POST", body: JSON.stringify({enabled})}));
    showToast(enabled ? "Veloce wakes the computer for scans when it is plugged in." : "Scans no longer wake the computer.", "success");
  } catch (error) {
    renderSchedule(savedSchedule);
    showToast(error.message);
  }
}

async function toggleSchedule() {
  if (!savedSchedule) return;
  const enabled = byId("schedule-enabled").checked;
  scheduleDirty = false;
  await postSchedule(enabled, savedSchedule.every, savedSchedule.unit,
    enabled ? "Automatic scans on." : "Automatic scans off.");
}

async function saveSchedule() {
  const every = Number(byId("schedule-every").value);
  const unit = byId("schedule-unit").value;
  if (!Number.isInteger(every) || every < 1) { showToast("Enter a whole number of 1 or more."); return; }
  await postSchedule(true, every, unit, `Scans run every ${every} ${every === 1 ? unit.slice(0, -1) : unit}.`);
}

async function saveKeepReports() {
  const count = Number(byId("keep-reports").value);
  if (!Number.isInteger(count) || count < 2 || count > 500) { showToast("Keep between 2 and 500 reports."); return; }
  try {
    renderSchedule(await api("/api/qsearch/keep-reports", {method: "POST", body: JSON.stringify({count})}));
    showToast(`The latest ${count} reports are kept.`, "success");
  } catch (error) {
    showToast(error.message);
  }
}

function renderHints(result) {
  const box = byId("report-hints");
  const hints = (result && result.hints) || [];
  box.replaceChildren(...hints.map((text) => { const p = document.createElement("p"); p.textContent = text; return p; }));
  box.classList.toggle("hidden", !hints.length);
}

function renderReport(result) {
  renderHints(result);
  byId("scan-results").classList.toggle("hidden", !result);
  if (!result || `${result.generated_unix}|${result.output}` === lastReportStamp) return;
  lastReportStamp = `${result.generated_unix}|${result.output}`;
  const evaluation = result.evaluation || {};
  const counts = evaluation.counts || {};
  const priorities = evaluation.priorities || {};
  const readiness = evaluation.readiness_percent;
  const hasScore = typeof readiness === "number";
  setText("readiness-value", hasScore ? `${readiness}%` : "n/a");
  setValueState("readiness-value", hasScore ? (readiness >= 80 ? "good" : (readiness >= 30 ? "warn" : "bad")) : "");
  setText("readiness-detail", hasScore
    ? `${counts.pqc_ready || 0} of ${(counts.pqc_ready || 0) + (counts.quantum_vulnerable || 0)} classified findings`
    : "No classified findings");
  setText("vulnerable-count", counts.quantum_vulnerable || 0);
  setText("vulnerable-detail", `${counts.high_risk || 0} high risk`);
  setText("p1-count", priorities.P1 || 0);
  setText("priority-detail", `P2: ${priorities.P2 || 0} · P3: ${priorities.P3 || 0}`);
  setText("pqc-count", counts.pqc_ready || 0);
  // Quantum-safe cryptography (AES, SHA-2, SHA-3, HMAC, key derivation) is
  // listed for a full inventory but never counted as risk or readiness.
  const safe = counts.quantum_safe || 0;
  setText("pqc-detail", safe ? `Findings · ${safe} quantum-safe (AES, SHA-2, HMAC…) listed` : "Findings");

  const cbom = result.cbom || {};
  const sig = cbom.signature || {};
  setText("cbom-note", `${counts.assets || 0} assets · ${cbom.format || "CycloneDX"} ${cbom.spec_version || ""}`.trim()
    + (sig.signed ? " · Signed" : ""));
  // Who signed this CBOM (key IDs to compare on the receiving side), or why not.
  const sigNote = byId("cbom-signature");
  sigNote.classList.toggle("hidden", !sig.signed && !sig.reason);
  sigNote.textContent = sig.signed
    ? "Signed by this computer (keys kept by Windows): " +
      (sig.signers || []).map((s) => `${s.algorithm} key ${s.key_id}` + (s.valid === false ? " (INVALID)" : "")).join(" · ")
    : `Not signed: ${sig.reason || ""}`;
  const cbomBody = byId("cbom-body");
  cbomBody.replaceChildren();
  (result.assets || []).forEach((asset) => {
    const row = document.createElement("tr");
    const name = cell(asset.name, "asset-name");
    name.title = (asset.locations || []).join("\n");
    row.append(name, cell(asset.asset_type),
      chipCell(asset.classification, `classification ${classificationClass(asset.classification)}`),
      priorityCell(asset.priority), cell(String(asset.occurrences)), cell(asset.target || "—"));
    cbomBody.append(row);
  });

  const blindSpots = result.blind_spots || [];
  byId("blind-panel").classList.toggle("hidden", blindSpots.length === 0);
  setText("blind-note", String(blindSpots.length));
  const blind = byId("blind-spots");
  blind.replaceChildren();
  blindSpots.forEach((item) => blind.append(noteItem(item.asset, item.limitation)));

  let excluded = result.excluded_report_findings ? ` · ${result.excluded_report_findings} in old reports or skipped folders not counted` : "";
  if (result.mentions) excluded += ` · ${result.mentions} only mentioned in comments, docs, messages or test names, not counted`;
  setText("findings-note", (result.findings_truncated ? `First ${result.findings_shown || result.findings.length} of ${result.counts.total}` : String(result.counts.total)) + excluded);
  const body = byId("findings-body");
  body.replaceChildren();
  result.findings.forEach((finding) => {
    const row = document.createElement("tr");
    const asset = cell(finding.asset); asset.title = finding.evidence;
    row.append(cell(finding.algorithm),
      chipCell(finding.classification, `classification ${classificationClass(finding.classification)}`),
      priorityCell(finding.priority), cell(finding.service), asset);
    body.append(row);
  });
}

async function refreshOverview() {
  if (overviewTimer) window.clearTimeout(overviewTimer);
  let delay = 60000;
  try {
    const overview = await api("/api/qsearch/overview");
    renderLicense(overview.license);
    if (overview.license.qsearch_enabled) {
      renderFolders(overview.watch_folders || [], overview.skip_folders || [],
                    overview.result && overview.result.skipped);
      renderSchedule(overview.schedule);
      renderEndpoints(overview.tls);
      const networkBusy = renderNetwork(overview.network);
      renderDiscovery(overview.discovery, overview.result, overview.qsearch_available);
      renderReport(overview.result);
      renderChanges(overview.result && overview.result.changes, overview.result);
      const sending = renderIntegrations(overview.integrations);
      if (overview.discovery.state === "running" || sending || networkBusy) delay = 1500;
    } else {
      lastReportStamp = null;
    }
  } catch (error) {
    showToast(error.message);
  }
  overviewTimer = window.setTimeout(refreshOverview, delay);
}

async function activateKey() {
  const input = byId("api-key");
  const button = byId("activate-key");
  const apiKey = input.value.trim();
  if (!apiKey) { showToast("Enter a Lightrider API key."); return; }
  button.disabled = true;
  button.textContent = "Checking…";
  try {
    await api("/api/license", {method: "POST", body: JSON.stringify({api_key: apiKey})});
    input.value = "";
    showToast("API key active.", "success");
  } catch (error) {
    showToast(error.message);
  } finally {
    button.disabled = false;
    button.textContent = "Activate";
    await refreshOverview();
  }
}

async function licenseAction(path, message) {
  try {
    const status = await api(path, {method: "POST", body: "{}"});
    showToast(message || status.message, status.state === "invalid" || status.state === "expired" ? "error" : "info");
  } catch (error) {
    showToast(error.message);
  }
  await refreshOverview();
}

async function rescan() {
  byId("rescan").disabled = true;
  try {
    await api("/api/qsearch/rescan", {method: "POST", body: "{}"});
  } catch (error) {
    showToast(error.message);
  }
  await refreshOverview();
}

async function changeFolder(action, path, list = "scan") {
  try {
    await api(list === "skip" ? "/api/qsearch/skip-folders" : "/api/qsearch/folders",
              {method: "POST", body: JSON.stringify({action, path})});
  } catch (error) {
    showToast(error.message);
  }
  await refreshOverview();
}

function renderEndpoints(tls) {
  const list = byId("tls-endpoints");
  list.replaceChildren();
  const endpoints = (tls && tls.endpoints) || [];
  byId("tls-check").disabled = endpoints.length === 0;
  if (!endpoints.length) {
    const empty = document.createElement("li");
    empty.className = "empty";
    empty.textContent = "No endpoints yet. Add a host name, for example your company website.";
    list.append(empty);
  }
  endpoints.forEach((e) => {
    const item = document.createElement("li");
    const name = document.createElement("span"); name.className = "endpoint-name"; name.textContent = e.endpoint;
    const detail = document.createElement("span"); detail.className = "endpoint-detail";
    const state = document.createElement("span"); state.className = "flow-state";
    if (!e.checked_unix) {
      state.classList.add("off"); state.textContent = "Not checked yet";
    } else if (!e.ok) {
      state.classList.add("warn"); state.textContent = "Not reachable"; detail.textContent = e.error || "";
    } else if (e.post_quantum) {
      // With the full check, this chip covers the key exchange only; the
      // authentication and policy result sit beside it.
      state.classList.add("good");
      // Never "ready" on the key exchange alone: authentication is shown separately.
      state.textContent = "Post-quantum key exchange";
      detail.textContent = [e.tls_version, e.group, e.certificate_key && `certificate ${e.certificate_key}`].filter(Boolean).join(" · ");
    } else {
      state.classList.add("bad"); state.textContent = "Quantum-vulnerable";
      detail.textContent = [e.tls_version, e.group || "classical key exchange", e.certificate_key && `certificate ${e.certificate_key}`].filter(Boolean).join(" · ");
    }
    const end = document.createElement("span"); end.className = "endpoint-end";
    const full = e.ok && e.pqc_tls && e.pqc_tls.available ? e.pqc_tls : null;
    if (full && full.policy) {
      const policy = document.createElement("span");
      policy.className = "flow-state " + (full.policy.pass ? "good" : "bad");
      policy.textContent = `${full.profile}: ${full.policy.pass ? "pass" : "fail"}`;
      if (full.policy.reasons && full.policy.reasons.length) policy.title = full.policy.reasons.join("\n");
      end.append(policy);
    }
    const remove = document.createElement("button"); remove.className = "quiet-button inline"; remove.textContent = "Remove";
    remove.addEventListener("click", () => changeEndpoint("remove", e.endpoint));
    end.append(state, remove);
    item.append(name, detail, end);
    if (full) item.append(pqcTlsDetail(full));
    list.append(item);
  });
  byId("tls-checked").textContent = tls && tls.checked_unix ? `Last checked ${new Date(tls.checked_unix * 1000).toLocaleString()}` : "";
  renderTlsTrust(tls);
}

// The full TLS 1.3 handshake (OpenSSL 3.5): authentication, chain, policy.
function pqcTlsDetail(full) {
  const box = document.createElement("div"); box.className = "pqc-tls";
  const seen = full.handshake || {};
  const line = (label, text, kind) => {
    const row = document.createElement("div");
    const key = document.createElement("span"); key.className = "pqc-tls-key"; key.textContent = label;
    const value = document.createElement("span"); value.textContent = text;
    if (kind) value.className = kind;
    row.append(key, value); box.append(row);
  };
  if (!seen.connected) {
    line("TLS 1.3", `handshake failed: ${seen.error || "unknown error"}`, "bad-text");
    return box;
  }
  line("Authentication", `${seen.signature || "unknown"}${seen.auth_post_quantum ? " (post-quantum)" : " (quantum-vulnerable)"}`,
       seen.auth_post_quantum ? "good-text" : "bad-text");
  line("Session", [(seen.protocol || "").replace("TLSv", "TLS "), seen.cipher, seen.group].filter(Boolean).join(" · "));
  const commonName = (subject) => { const m = /CN=([^,/]+)/.exec(subject || ""); return m ? m[1].trim() : subject; };
  const chain = (seen.chain || []).map((c) => `${commonName(c.subject)} (${c.key || "?"}, signed ${c.signature || "?"})`).join(" ← ");
  line("Chain", `${seen.verified ? "trusted" : `not trusted: ${seen.verify_message || "not verified"}`} against ${full.trust}${chain ? ` · ${chain}` : ""}`,
       seen.verified ? "" : "bad-text");
  if (seen.hybrid) line("Hybrid", seen.hybrid + (seen.hybrid_note ? ` (${seen.hybrid_note})` : ""));
  const policy = full.policy || {};
  line(full.profile, policy.pass ? "meets the policy" : (policy.reasons || []).join("; "), policy.pass ? "good-text" : "bad-text");
  return box;
}

function renderTlsTrust(tls) {
  if (!tls) return;
  const select = byId("tls-profile");
  if (!select.options.length) {
    Object.entries(tls.profiles || {}).forEach(([id, label]) => {
      const option = document.createElement("option"); option.value = id; option.textContent = label; select.append(option);
    });
  }
  if (document.activeElement !== select) select.value = tls.profile || "cnsa2";
  const ca = byId("tls-ca-file");
  if (document.activeElement !== ca) ca.value = tls.ca_file || "";
  const tool = tls.pqc_tool || {};
  byId("tls-tool").textContent = tool.available
    ? `Full TLS 1.3 check with OpenSSL ${tool.openssl}.`
    : `Key exchange only: ${tool.reason || "OpenSSL 3.5 not available"}. Install OpenSSL 3.5 or later (or set VELOCE_OPENSSL) for the authentication, chain and policy check.`;
}

async function saveTlsTrust() {
  try {
    renderEndpoints(await api("/api/qsearch/tls-trust", {method: "POST", body: JSON.stringify({
      ca_file: byId("tls-ca-file").value, profile: byId("tls-profile").value})}));
    showToast("Saved. Check now to use it.");
  } catch (error) {
    showToast(error.message);
  }
}

// A destination's message is text; never show "[object Object]".
function detailText(detail) {
  if (detail == null) return "";
  if (typeof detail === "string") return detail;
  if (typeof detail === "object") return detail.message || detail.error || JSON.stringify(detail);
  return String(detail);
}

async function changeEndpoint(action, endpoint) {
  try {
    const tls = await api("/api/qsearch/endpoints", {method: "POST", body: JSON.stringify({action, endpoint})});
    renderEndpoints(tls);
    return true;
  } catch (error) {
    showToast(error.message);
    return false;
  }
}

async function addEndpoint(event) {
  event.preventDefault();
  const input = byId("tls-endpoint");
  if (!input.value.trim()) return;
  if (await changeEndpoint("add", input.value)) {
    input.value = "";
    await checkEndpoints();
  }
}

async function checkEndpoints() {
  const button = byId("tls-check");
  button.disabled = true;
  button.textContent = "Checking…";
  try {
    renderEndpoints(await api("/api/qsearch/tls-check", {method: "POST", body: "{}"}));
  } catch (error) {
    showToast(error.message);
  } finally {
    button.textContent = "Check now";
    button.disabled = false;
  }
}

async function chooseFolder(list = "scan") {
  const button = byId(list === "skip" ? "skip-folder" : "choose-folder");
  button.disabled = true;
  try {
    const result = await api("/api/qsearch/select-directory", {method: "POST", body: "{}"});
    if (result.path) await changeFolder("add", result.path, list);
  } catch (error) {
    showToast(error.message);
  } finally {
    button.disabled = false;
  }
}

const shortPrint = (hex) => (hex ? `${hex.slice(0, 16)}…${hex.slice(-8)}` : "");
const formatMicros = (us) => (us >= 1000 ? `${(us / 1000).toFixed(2)} ms` : `${us} µs`);

// Key exchange (spec 6.4): this computer is one party. Messages move to the
// other computer as text; the secret appears only as a confirmation code.
let kexAvailable = true;
let kexBusy = false;
let kexOffer = null;
let kexFileTarget = null;
const kexResults = {start: null, respond: null};

function syncKex() {
  const role = byId("kex-respond").classList.contains("hidden") ? "start" : "respond";
  const result = kexResults[role];
  setText("kex-code", result ? result.confirmation_code : "—");
  setValueState("kex-code", result ? "good" : "");
  setText("kex-secret", result ? `${result.shared_secret_bytes} bytes` : "—");
  setText("kex-time", result ? formatMicros(result.elapsed_us) : "—");
  const idle = kexAvailable && !kexBusy;
  byId("kex-create").disabled = !idle;
  byId("kex-reply").disabled = !idle;
  byId("kex-finish").disabled = !idle || !kexOffer;
  byId("kex-offer-copy").disabled = byId("kex-offer-save").disabled = !kexOffer;
  byId("kex-answer-copy").disabled = byId("kex-answer-save").disabled = !byId("kex-answer-out").value;
  byId("kex-answer-open").disabled = byId("kex-offer-open").disabled = !kexAvailable;
}

function setKexRole(role) {
  byId("kex-start").classList.toggle("hidden", role !== "start");
  byId("kex-respond").classList.toggle("hidden", role !== "respond");
  [["kex-role-start", "start"], ["kex-role-respond", "respond"]].forEach(([id, name]) => {
    byId(id).classList.toggle("active", role === name);
    byId(id).setAttribute("aria-pressed", String(role === name));
  });
  syncKex();
}

function showKexOffer(offer) {
  kexOffer = offer;
  byId("kex-offer-out").value = offer ? offer.message : "";
  setText("kex-offer-note", offer
    ? `${offer.public_key_bytes} bytes · SHA-256 ${shortPrint(offer.public_key_sha256)}`
    : "The private key stays in the agent.");
}

async function kexStep(work) {
  if (kexBusy) return;
  kexBusy = true;
  syncKex();
  try {
    await work();
  } catch (error) {
    showToast(error.message);
  } finally {
    kexBusy = false;
    syncKex();
  }
}

const kexCreate = () => kexStep(async () => {
  kexResults.start = null;
  byId("kex-answer-in").value = "";
  showKexOffer(await api("/api/kex/offer", {method: "POST", body: "{}"}));
});

const kexFinish = () => kexStep(async () => {
  const message = byId("kex-answer-in").value;
  kexResults.start = await api("/api/kex/finish", {method: "POST", body: JSON.stringify({message})});
  showKexOffer(null);
});

const kexReply = () => kexStep(async () => {
  const message = byId("kex-offer-in").value;
  const answer = await api("/api/kex/respond", {method: "POST", body: JSON.stringify({message})});
  kexResults.respond = answer;
  byId("kex-answer-out").value = answer.message;
  setText("kex-answer-note", `${answer.ciphertext_bytes} bytes · SHA-256 ${shortPrint(answer.ciphertext_sha256)}`);
});

async function copyKexText(id) {
  const field = byId(id);
  try {
    await navigator.clipboard.writeText(field.value);
  } catch (error) {
    field.select();
    document.execCommand("copy");
  }
  showToast("Copied.", "success");
}

function saveKexText(id, name) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([`${byId(id).value}\n`], {type: "text/plain"}));
  link.download = name;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

function openKexFile(target) {
  kexFileTarget = target;
  byId("kex-file").value = "";
  byId("kex-file").click();
}

async function readKexFile() {
  const file = byId("kex-file").files[0];
  if (!file || !kexFileTarget) return;
  if (file.size > 16384) { showToast("This file is not a Veloce key-exchange message."); return; }
  byId(kexFileTarget).value = (await file.text()).trim();
}

async function refreshKex() {
  try {
    const state = await api("/api/kex/state");
    kexAvailable = state.available;
    if (!kexAvailable) setText("kex-message", "Not available: this build does not include the Veloce runtime.");
    showKexOffer(state.offer);
  } catch (error) {
    showToast(error.message);
  }
  syncKex();
}

async function initialize() {
  if (!token) { showToast("The desktop security token is missing. Restart Veloce Desktop."); return; }
  try {
    const info = await api("/api/platform");
    setText("platform-label", `${info.platform} ${info.machine}\nVeloce Desktop ${info.app_version}`);
    thisComputer = [info.platform, info.platform_release, info.machine].filter(Boolean).join(" ");
  } catch (error) {
    showToast(error.message);
  }
  await refreshKex();
  await refreshOverview();
  await refreshFips();
}

document.querySelectorAll(".nav-item").forEach((item) => item.addEventListener("click", () => switchPage(item.dataset.page)));
// The dashboard keeps itself current; there is no refresh control.
window.setInterval(() => {
  if (document.visibilityState === "visible" && byId("dashboard-page").classList.contains("active")) refreshFips();
}, 60000);
byId("run-self-test").addEventListener("click", runSelfTests);
byId("mixin-toggle").addEventListener("change", toggleMixin);
byId("activate-key").addEventListener("click", activateKey);
byId("api-key").addEventListener("keydown", (event) => { if (event.key === "Enter") activateKey(); });
byId("check-key").addEventListener("click", () => licenseAction("/api/license/check"));
byId("remove-key").addEventListener("click", () => licenseAction("/api/license/remove", "API key removed. qSearch is locked."));
byId("choose-folder").addEventListener("click", () => chooseFolder("scan"));
byId("skip-folder").addEventListener("click", () => chooseFolder("skip"));
byId("keep-save").addEventListener("click", saveKeepReports);
byId("keep-reports").addEventListener("keydown", (event) => { if (event.key === "Enter") saveKeepReports(); });
byId("tls-add").addEventListener("submit", addEndpoint);
byId("tls-check").addEventListener("click", checkEndpoints);
byId("tls-trust-save").addEventListener("click", saveTlsTrust);
byId("rescan").addEventListener("click", rescan);
byId("schedule-enabled").addEventListener("change", toggleSchedule);
byId("schedule-save").addEventListener("click", saveSchedule);
byId("schedule-wake").addEventListener("change", toggleWake);
["schedule-every", "schedule-unit"].forEach((id) => byId(id).addEventListener("input", () => {
  scheduleDirty = true;
  byId("schedule-save").disabled = false;
}));
byId("schedule-every").addEventListener("keydown", (event) => { if (event.key === "Enter") saveSchedule(); });
byId("kex-role-start").addEventListener("click", () => setKexRole("start"));
byId("kex-role-respond").addEventListener("click", () => setKexRole("respond"));
byId("kex-create").addEventListener("click", kexCreate);
byId("kex-finish").addEventListener("click", kexFinish);
byId("kex-reply").addEventListener("click", kexReply);
byId("kex-offer-copy").addEventListener("click", () => copyKexText("kex-offer-out"));
byId("kex-answer-copy").addEventListener("click", () => copyKexText("kex-answer-out"));
byId("kex-offer-save").addEventListener("click", () => saveKexText("kex-offer-out", "veloce-public-key.txt"));
byId("kex-answer-save").addEventListener("click", () => saveKexText("kex-answer-out", "veloce-ciphertext.txt"));
byId("kex-offer-open").addEventListener("click", () => openKexFile("kex-offer-in"));
byId("kex-answer-open").addEventListener("click", () => openKexFile("kex-answer-in"));
byId("kex-file").addEventListener("change", readKexFile);
byId("open-report").addEventListener("click", async () => {
  try { await api("/api/qsearch/open-report", {method: "POST", body: "{}"}); }
  catch (error) { showToast(error.message); }
});
byId("quit-button").addEventListener("click", async () => {
  try { await api("/api/shutdown", {method: "POST", body: "{}"}); }
  finally { document.body.textContent = "Veloce Desktop has stopped. You may close this tab."; }
});

// ------------------------------------------------ scan schedule (Phase 1)
const TRIGGER_TEXT = {first: "first scan", scheduled: "background task", schedule: "schedule", launch: "at start", manual: "Scan now", activation: "key activation", folders: "scope change"};

function formatWhen(unixSeconds) {
  if (!unixSeconds) return "";
  return new Date(unixSeconds * 1000).toLocaleString(undefined, {dateStyle: "medium", timeStyle: "short"});
}

// ------------------------------------------------------- what changed
function sparkline(svg, points) {
  svg.replaceChildren();
  const values = points.map((p) => p.readiness_percent).filter((v) => typeof v === "number");
  if (values.length < 2) return;
  const min = Math.min(...values), max = Math.max(...values);
  const span = Math.max(1, max - min);
  const step = 160 / (values.length - 1);
  const coords = values.map((v, i) => `${(i * step).toFixed(1)},${(36 - ((v - min) / span) * 32).toFixed(1)}`);
  const ns = "http://www.w3.org/2000/svg";
  const line = document.createElementNS(ns, "polyline");
  line.setAttribute("points", coords.join(" "));
  line.setAttribute("class", "spark-line");
  const dot = document.createElementNS(ns, "circle");
  const [x, y] = coords[coords.length - 1].split(",");
  dot.setAttribute("cx", x); dot.setAttribute("cy", y); dot.setAttribute("r", "3");
  dot.setAttribute("class", "spark-dot");
  svg.append(line, dot);
}

function signed(value, suffix = "") {
  const n = Number(value || 0);
  return `${n > 0 ? "+" : ""}${n}${suffix}`;
}

function renderChanges(changes, result) {
  const panel = byId("changes-panel");
  panel.classList.toggle("hidden", !changes);
  if (!changes) return;
  byId("changes-baseline").classList.toggle("hidden", !changes.baseline);
  byId("changes-body").classList.toggle("hidden", changes.baseline);
  setText("changes-note", changes.baseline ? "Baseline" : `vs ${formatWhen(changes.previous_generated_unix)}`);
  if (changes.baseline) return;
  setText("changes-new", signed(changes.new_findings));
  setText("changes-resolved", String(changes.resolved_findings || 0));
  setText("changes-readiness", signed(changes.readiness_delta, " pts"));
  setValueState("changes-readiness", changes.readiness_delta > 0 ? "good" : (changes.readiness_delta < 0 ? "bad" : ""));
  sparkline(byId("changes-trend"), changes.trend || []);
  byId("changes-scanner").classList.toggle("hidden", !changes.scanner_changed);
  byId("changes-gap").classList.toggle("hidden", !changes.gap);
  if (changes.gap) {
    const g = changes.gap;
    const missed = g.missed || 1;
    setText("changes-gap", `No scan from ${formatWhen(g.from_unix)} to ${formatWhen(g.to_unix)} ` +
      `(${missed} scheduled scan${missed === 1 ? "" : "s"} missed): ` +
      (g.background ? "the computer was off, asleep or signed out." : "the computer was off or Veloce was closed."));
  }

  const classes = {};
  ((result && result.assets) || []).forEach((a) => { classes[a.name] = a.classification; });
  const chips = byId("changes-algorithms");
  chips.replaceChildren();
  (changes.new_algorithms || []).forEach((name) => {
    const chip = document.createElement("span");
    chip.className = `classification ${classificationClass(classes[name])}`;
    chip.textContent = `New: ${name}`;
    chips.append(chip);
  });
  (changes.removed_algorithms || []).forEach((name) => {
    const chip = document.createElement("span");
    chip.className = "classification context removed";
    chip.textContent = `Gone: ${name}`;
    chips.append(chip);
  });
  if (!chips.children.length) {
    const none = document.createElement("span");
    none.className = "field-note";
    none.textContent = "No algorithm appeared or disappeared.";
    chips.append(none);
  }
  const list = byId("changes-list");
  list.replaceChildren();
  (changes.new || []).slice(0, 12).forEach((item) => {
    const row = document.createElement("li");
    const priority = document.createElement("span");
    const known = ["P1", "P2", "P3"].includes(item.priority);
    priority.className = `priority ${known ? item.priority.toLowerCase() : "none"}`;
    priority.textContent = known ? item.priority : "—";
    const name = document.createElement("strong"); name.textContent = item.algorithm;
    const where = document.createElement("span"); where.className = "change-where";
    where.textContent = item.line ? `${item.location}:${item.line}` : item.location;
    row.append(priority, name, where);
    list.append(row);
  });
}

// --------------------------------------------------- network discovery
let networkLoaded = false;
let networkWasRunning = false;

const PQ_TLS_GROUPS = new Set(["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024", "X25519Kyber768Draft00"]);
const PQ_SSH_KEX = new Set(["mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"]);

function netCell(text, small) {
  const td = document.createElement("td");
  td.textContent = text;
  if (small) { const s = document.createElement("small"); s.textContent = small; td.append(s); }
  return td;
}

function statusCell(kexPq, authPq) {
  const td = document.createElement("td");
  const chip = document.createElement("span");
  chip.className = "flow-state";
  if (kexPq && authPq) { chip.classList.add("good"); chip.textContent = "Post-quantum"; }
  else if (kexPq && authPq === false) { chip.classList.add("warn"); chip.textContent = "Key exchange only"; }
  else if (kexPq) { chip.classList.add("good"); chip.textContent = "Post-quantum key exchange"; }
  else { chip.classList.add("bad"); chip.textContent = "Quantum-vulnerable"; }
  td.append(chip);
  return td;
}

let lastNetwork = null;
const networkOpenSites = new Set();

function networkMode() { return byId("net-mode").value; }

// One kind of discovery at a time: the dropdown shows its form and only its results.
function showNetworkMode(mode) {
  document.querySelectorAll("[data-net-mode]").forEach((box) => box.classList.toggle("hidden", box.dataset.netMode !== mode));
  try { localStorage.setItem("veloce.networkMode", mode); } catch (error) { /* storage unavailable */ }
  if (lastNetwork) renderNetwork(lastNetwork);
}

function networkRows(network, mode) {
  const rows = [];
  const range = mode === "range" ? network.range : null;
  ((range && range.services) || []).filter((r) => r.ok).forEach((r) => {
    if (r.protocol === "tls") {
      const key = r.certificate_key || "";
      rows.push({server: r.endpoint, sub: r.certificate_subject || "", protocol: r.tls_version || "TLS",
                 kex: r.group || "classical", auth: key ? `certificate ${key}` : "not read",
                 kexPq: Boolean(r.post_quantum), authPq: key ? key.startsWith("ML-DSA") : null, seen: "Range scan"});
    } else if (r.protocol === "ssh") {
      rows.push({server: r.endpoint, sub: r.banner || "", protocol: "SSH",
                 kex: r.agreed_kex || (r.kex || [])[0] || "unknown",
                 auth: (r.host_keys || []).slice(0, 3).join(", ") || "unknown",
                 kexPq: Boolean(r.post_quantum), authPq: (r.host_keys || []).length ? false : null, seen: "Range scan"});
    }
  });
  const traffic = mode === "traffic" ? network.traffic : null;
  ((traffic && traffic.servers) || []).forEach((sv) => {
    const where = `${sv.server_ip.includes(":") ? `[${sv.server_ip}]` : sv.server_ip}:${sv.port}`;
    const agreed = Object.entries(sv.agreed || {});
    const kexText = agreed.map(([k, n]) => (agreed.length > 1 ? `${k} ×${n}` : k)).join(", ") || "not seen";
    const seen = `${sv.connections} connection${sv.connections === 1 ? "" : "s"}` + (sv.clients > 1 ? `, ${sv.clients} clients` : "");
    if (sv.protocol === "tls") {
      const pq = agreed.length > 0 && agreed.every(([k]) => PQ_TLS_GROUPS.has(k));
      const cert = sv.certificate && sv.certificate.key;
      rows.push({server: sv.name || where, sub: sv.name ? where : "", protocol: (sv.versions || []).join(", ") || "TLS",
                 kex: kexText, auth: cert ? `certificate ${cert}` : "certificate encrypted (TLS 1.3)",
                 kexPq: pq, authPq: cert ? cert.startsWith("ML-DSA") : null, seen,
                 site: sv.site || sv.name || where, yours: Boolean(sv.yours), connections: sv.connections});
    } else {
      const pq = agreed.length > 0 && agreed.every(([k]) => PQ_SSH_KEX.has(k));
      const hk = Object.keys(sv.host_key || {});
      rows.push({server: where, sub: sv.banner || "", protocol: "SSH", kex: kexText,
                 auth: hk.join(", ") || "not seen", kexPq: pq, authPq: hk.length ? false : null, seen,
                 site: sv.site || sv.server_ip, yours: Boolean(sv.yours), connections: sv.connections});
    }
  });
  return rows;
}

function renderNetwork(network) {
  if (!network) return false;
  lastNetwork = network;
  const mode = networkMode();
  const settings = network.settings || {};
  if (!networkLoaded) {
    byId("net-targets").value = settings.targets || "";
    byId("net-ports").value = settings.ports || "";
    byId("net-with-scan").checked = Boolean(settings.with_scan);
    byId("net-own").value = settings.own || "";
    const select = byId("net-seconds");
    select.innerHTML = "";
    (network.capture_seconds || [30, 60, 120, 300]).forEach((secs) => {
      const option = document.createElement("option");
      option.value = String(secs);
      option.textContent = secs < 60 ? `${secs} seconds` : `${secs / 60} minute${secs === 60 ? "" : "s"}`;
      if (secs === 60) option.selected = true;
      select.append(option);
    });
    networkLoaded = true;
  }
  const capture = network.capture || {};
  byId("net-capture-note").textContent = capture.live ? `Uses ${capture.tool}. ${capture.note}` : capture.note || "";
  const job = network.job || {};
  const running = job.state === "running";
  byId("net-job").classList.toggle("hidden", !running);
  if (running) {
    let label = job.label || "Working";
    if (job.kind === "capture" && job.ends_unix) {
      const left = Math.max(0, job.ends_unix - Math.floor(Date.now() / 1000));
      if (job.progress === "Listening") label += left ? ` · ${left} s left` : " · finishing";
    }
    byId("net-job-label").textContent = label;
    byId("net-job-progress").textContent = job.progress && job.progress !== "Listening" ? job.progress
      : (job.kind === "capture" ? "Browse or use network apps now: their handshakes are recorded." : "");
  }
  ["net-scan", "net-listen", "net-file-read"].forEach((id) => { byId(id).disabled = running; });
  byId("net-listen").disabled = running || !capture.live;
  if (running && job.kind) {
    const want = job.kind === "range" ? "range" : "traffic";
    if (networkMode() !== want) { byId("net-mode").value = want; showNetworkMode(want); }
  }
  if (networkWasRunning && !running && job.state) {
    if (job.error) showToast(job.error);
    else showToast(job.stopped ? "Stopped. The results so far are shown." : "Network discovery finished. Run Scan now to add it to the report.", job.stopped ? "info" : "success");
  }
  networkWasRunning = running;

  const rows = networkRows(network, mode);
  const body = byId("net-body");
  body.innerHTML = "";
  const rowEl = (r, child) => {
    const tr = document.createElement("tr");
    if (child) tr.className = "net-child";
    tr.append(netCell(r.server, r.sub), netCell(r.protocol), netCell(r.kex), netCell(r.auth), statusCell(r.kexPq, r.authPq), netCell(r.seen));
    return tr;
  };
  if (mode === "traffic") {
    // Grouped by site (registrable domain, Public Suffix List): yours first,
    // then external sites, each opened with a click.
    const sites = new Map();
    rows.forEach((r) => { if (!sites.has(r.site)) sites.set(r.site, []); sites.get(r.site).push(r); });
    const ordered = [...sites.entries()].sort((a, b) =>
      (b[1].some((r) => r.yours) - a[1].some((r) => r.yours))
      || (b[1].reduce((n, r) => n + (r.connections || 0), 0) - a[1].reduce((n, r) => n + (r.connections || 0), 0))
      || a[0].localeCompare(b[0]));
    ordered.forEach(([site, list]) => {
      const yours = list.some((r) => r.yours);
      const open = networkOpenSites.has(site) || (yours && !networkOpenSites.has(`-${site}`));
      const allPq = list.every((r) => r.kexPq), nonePq = !list.some((r) => r.kexPq);
      const head = document.createElement("tr");
      head.className = "net-site";
      const td = document.createElement("td");
      td.colSpan = 6;
      const caret = document.createElement("span"); caret.className = "net-caret"; caret.textContent = open ? "▾" : "▸";
      const label = document.createElement("span"); label.textContent = site;
      const meta = document.createElement("small");
      meta.textContent = `${yours ? "yours, counted" : "external, listed only"} · ${list.length} server${list.length === 1 ? "" : "s"} · ` +
        (allPq ? "all post-quantum key exchange" : nonePq ? "all quantum-vulnerable" : "mixed");
      td.append(caret, label, meta);
      head.append(td);
      head.addEventListener("click", () => {
        if (open) { networkOpenSites.delete(site); networkOpenSites.add(`-${site}`); }
        else { networkOpenSites.add(site); networkOpenSites.delete(`-${site}`); }
        renderNetwork(lastNetwork);
      });
      body.append(head);
      if (open) list.forEach((r) => body.append(rowEl(r, true)));
    });
  } else {
    rows.forEach((r) => body.append(rowEl(r, false)));
  }
  const parts = [];
  if (mode === "range" && network.range) {
    const r = network.range;
    const ok = (r.services || []).filter((x) => x.ok);
    parts.push(`Range scan ${formatWhen(r.finished_unix)}: ${r.addresses} address${r.addresses === 1 ? "" : "es"} × ${(r.ports || []).length} ports, ` +
               `${ok.filter((x) => x.protocol === "tls").length} TLS and ${ok.filter((x) => x.protocol === "ssh").length} SSH services${r.stopped ? " (stopped early)" : ""}.`);
  }
  if (mode === "traffic" && network.traffic) {
    const t = network.traffic;
    parts.push(`Traffic (${t.source}${t.seconds ? `, ${t.seconds} s` : ""}, ${formatWhen(t.captured_unix)}): ` +
               `${(t.packets || 0).toLocaleString()} packets, ${t.connections} TLS, QUIC or SSH handshakes, ${(t.servers || []).length} servers ` +
               `on ${new Set((t.servers || []).map((s) => s.site)).size} sites: ` +
               `${new Set((t.servers || []).filter((s) => s.yours).map((s) => s.site)).size} yours (counted), the rest external (listed only).`);
    const d = t.diagnostics || {};
    if (t.note && (!t.connections || d.truncated)) parts.push(t.note);
  }
  byId("net-summary").textContent = parts.join(" ");
  const clients = byId("net-clients");
  clients.innerHTML = "";
  ((mode === "traffic" && network.traffic && network.traffic.classical_clients) || []).slice(0, 10).forEach((c) => {
    const li = document.createElement("li");
    const title = document.createElement("span"); title.className = "note-title";
    title.textContent = `Client ${c.client_ip} offered only classical groups (${(c.groups || []).join(", ") || "none listed"}) in ${c.classical_only} of ${c.connections} TLS connections`;
    const sub = document.createElement("span"); sub.className = "field-note"; sub.textContent = (c.names || []).slice(0, 3).join(", ");
    li.append(title, sub);
    clients.append(li);
  });
  const has = Boolean(mode === "range" ? network.range : network.traffic);
  byId("net-results").classList.toggle("hidden", !has);
  byId("net-results-title").textContent = mode === "range" ? "Found by the range scan" : "Seen in network traffic";
  byId("net-clear-range").classList.toggle("hidden", mode !== "range" || !network.range);
  byId("net-clear-traffic").classList.toggle("hidden", mode !== "traffic" || !network.traffic);
  const pq = rows.filter((r) => r.kexPq).length;
  const siteCount = new Set(rows.map((r) => r.site)).size;
  byId("network-note").textContent = has ? (mode === "traffic"
      ? `${siteCount} site${siteCount === 1 ? "" : "s"} · ${rows.length} servers · ${pq} with post-quantum key exchange`
      : `${rows.length} server${rows.length === 1 ? "" : "s"} · ${pq} with post-quantum key exchange`)
    : (mode === "range" ? "No range scan yet" : "Not listened yet");
  return running;
}

async function saveNetwork(quiet = false) {
  const state = await api("/api/network/settings", {method: "POST", body: JSON.stringify({
    targets: byId("net-targets").value, ports: byId("net-ports").value, with_scan: byId("net-with-scan").checked})});
  byId("net-ports").value = state.settings.ports;
  if (!quiet) showToast("Network range saved.", "success");
  return state;
}

async function networkAction(work) {
  try { renderNetwork(await work()); networkWasRunning = true; } catch (error) { showToast(error.message); }
  await refreshOverview();
}

byId("net-own-save").addEventListener("click", async () => {
  try {
    const state = await api("/api/network/settings", {method: "POST", body: JSON.stringify({own: byId("net-own").value})});
    byId("net-own").value = state.settings.own;
    renderNetwork(state);
    showToast("Your organization's domains and networks saved. Run Scan now to apply them to the report.", "success");
  } catch (error) { showToast(error.message); }
});
byId("net-mode").addEventListener("change", (event) => showNetworkMode(event.target.value));
try {
  const remembered = localStorage.getItem("veloce.networkMode");
  if (remembered === "range" || remembered === "traffic") { byId("net-mode").value = remembered; showNetworkMode(remembered); }
} catch (error) { /* storage unavailable */ }
byId("net-save").addEventListener("click", () => saveNetwork().catch((error) => showToast(error.message)));
byId("net-scan").addEventListener("click", () => networkAction(async () => {
  await saveNetwork(true);
  return api("/api/network/scan", {method: "POST", body: "{}"});
}));
byId("net-listen").addEventListener("click", () => networkAction(() =>
  api("/api/network/capture", {method: "POST", body: JSON.stringify({seconds: Number(byId("net-seconds").value)})})));
byId("net-file-choose").addEventListener("click", async () => {
  try {
    const result = await api("/api/network/select-file", {method: "POST", body: "{}"});
    if (result.path) byId("net-file").value = result.path;
  } catch (error) { showToast(error.message); }
});
byId("net-file-read").addEventListener("click", () => networkAction(() =>
  api("/api/network/analyze", {method: "POST", body: JSON.stringify({path: byId("net-file").value})})));
byId("net-stop").addEventListener("click", () => networkAction(() => api("/api/network/stop", {method: "POST", body: "{}"})));
["range", "traffic"].forEach((which) => byId(`net-clear-${which}`).addEventListener("click", async () => {
  try { renderNetwork(await api("/api/network/clear", {method: "POST", body: JSON.stringify({which})})); }
  catch (error) { showToast(error.message); }
}));

// ------------------------------------------------------------ migrate
const DEST_LABELS = {lightrider: "Light Rider PQC platform", splunk: "Splunk", sentinel: "Microsoft Sentinel", sonarqube: "SonarQube", cbom: "CBOM file", r2: "Cloudflare R2"};
let integrationsLoaded = false;
let deliveryWasRunning = false;

const MIGRATE_HINT = "Choose a destination, enter its details, then send.";
let integrationTargets = {};

function destCard(target) { return document.querySelector(`.dest-card[data-target="${target}"]`); }
function chosenTarget() { return byId("migrate-target").value; }

// One destination at a time: the dropdown shows that destination's details.
function showDest(target) {
  document.querySelectorAll(".dest-card").forEach((card) => card.classList.toggle("hidden", card.dataset.target !== target));
  try { if (target) localStorage.setItem("veloce.migrateTarget", target); } catch (error) { /* storage unavailable */ }
  updateSendButton();
}

function updateSendButton(running = deliveryWasRunning) {
  const target = chosenTarget();
  const button = byId("migrate-send");
  button.disabled = running || !target;
  const action = target === "cbom" ? "Save the CBOM file" : target ? `Send to ${DEST_LABELS[target]}` : "Send";
  button.textContent = running ? "Sending…" : action;
}

// The dropdown names say which destinations are set up, and the note under it
// which ones are sent to automatically after every scan.
function renderDestPicker() {
  const select = byId("migrate-target");
  [...select.options].forEach((option) => {
    if (!option.value) return;
    const info = integrationTargets[option.value] || {};
    if (!option.dataset.name) option.dataset.name = option.textContent;
    option.textContent = option.dataset.name + (info.configured ? " · set up" : "");
  });
  const auto = Object.entries(integrationTargets)
    .filter(([, info]) => info.configured && (info.settings || {}).auto)
    .map(([target]) => DEST_LABELS[target]);
  byId("migrate-auto").textContent = auto.length ? `Sent after every scan: ${auto.join(", ")}` : "";
}

function fillDestCard(card, info) {
  const values = info.settings || {};
  card.querySelectorAll("[data-key]").forEach((input) => {
    const key = input.dataset.key;
    if (!(key in values)) return;
    if (input.type === "checkbox") input.checked = Boolean(values[key]);
    else input.value = values[key] ?? "";
  });
  const secret = card.querySelector("[data-secret]");
  if (secret) {
    secret.value = "";
    secret.placeholder = info.has_secret ? "Stored securely on this computer (type to replace)" : secret.dataset.placeholder || secret.placeholder;
  }
  card.dataset.dirty = "";
}

function renderDestState(card, info) {
  const last = info.last;
  let label = "Not set up", state = "off";
  if (info.configured) { label = "Ready"; state = "good"; }
  if (last && last.ok === false) { label = "Last send failed"; state = "bad"; }
  else if (last && last.ok) { label = `Sent ${formatAge(last.at_unix) || "just now"}`; state = "good"; }
  setFlowStateEl(card.querySelector(".dest-state"), label, state);
  const lastLine = card.querySelector(".dest-last");
  lastLine.textContent = last ? `${last.ok ? "Last send" : "Last attempt"} ${formatWhen(last.at_unix)}: ${last.detail}` : "";
  lastLine.classList.toggle("value-bad", Boolean(last && last.ok === false));
  card.classList.toggle("ready", Boolean(info.configured));
}

function setFlowStateEl(element, label, state) {
  element.textContent = label;
  element.classList.remove("good", "warn", "bad", "off");
  if (state) element.classList.add(state);
}

function renderIntegrations(integrations) {
  if (!integrations) return;
  Object.entries(integrations.targets || {}).forEach(([target, info]) => {
    const card = destCard(target);
    if (!card) return;
    if (!integrationsLoaded || !card.dataset.dirty) fillDestCard(card, info);
    renderDestState(card, info);
  });
  integrationTargets = integrations.targets || {};
  renderDestPicker();
  integrationsLoaded = true;
  const job = integrations.job || {};
  const running = job.state === "running";
  updateSendButton(running);
  if (running) {
    setText("migrate-status", `Sending to ${(job.targets || []).map((t) => DEST_LABELS[t]).join(", ")}…`);
  } else if (deliveryWasRunning && job.state) {
    const failed = (job.results || []).filter((r) => !r.ok);
    if (job.error) showToast(job.error);
    else if (failed.length) showToast(`${failed.map((r) => DEST_LABELS[r.target]).join(", ")}: ${detailText(failed[0].detail)}`);
    else showToast(`Sent to ${(job.results || []).map((r) => DEST_LABELS[r.target]).join(", ")}.`, "success");
    setText("migrate-status", MIGRATE_HINT);
  }
  deliveryWasRunning = running;
  return running;
}

function collectDest(card) {
  const settings = {};
  card.querySelectorAll("[data-key]").forEach((input) => {
    settings[input.dataset.key] = input.type === "checkbox" ? input.checked : input.value.trim();
  });
  const secretInput = card.querySelector("[data-secret]");
  const secret = secretInput && secretInput.value.trim() ? secretInput.value.trim() : undefined;
  return {target: card.dataset.target, settings, secret};
}

async function saveDest(card, quiet = false) {
  const payload = collectDest(card);
  const state = await api("/api/integrations/save", {method: "POST", body: JSON.stringify(payload)});
  card.dataset.dirty = "";
  renderIntegrations(state);
  fillDestCard(card, state.targets[card.dataset.target]);
  if (!quiet) showToast(`${DEST_LABELS[card.dataset.target]} settings saved.`, "success");
}

async function testDest(card) {
  const button = card.querySelector(".dest-test");
  button.disabled = true; button.textContent = "Testing…";
  try {
    if (card.dataset.dirty) await saveDest(card, true);
    const result = await api("/api/integrations/test", {method: "POST", body: JSON.stringify({target: card.dataset.target})});
    showToast(`${DEST_LABELS[card.dataset.target]}: ${detailText(result.detail)}`, result.ok ? "success" : "error");
  } catch (error) {
    showToast(error.message);
  } finally {
    button.disabled = false; button.textContent = "Test";
  }
}

async function sendSelected() {
  const target = chosenTarget();
  if (!target) { showToast("Choose a destination first."); return; }
  const cards = [destCard(target)];
  byId("migrate-send").disabled = true;
  try {
    for (const card of cards) if (card.dataset.dirty) await saveDest(card, true);
    await api("/api/integrations/send", {method: "POST", body: JSON.stringify({targets: cards.map((c) => c.dataset.target)})});
    deliveryWasRunning = true;
  } catch (error) {
    showToast(error.message);
  }
  await refreshOverview();
}

async function browseDest(card, key) {
  try {
    const result = await api("/api/qsearch/select-directory", {method: "POST", body: "{}"});
    if (result.path) {
      card.querySelector(`[data-key="${key}"]`).value = result.path;
      card.dataset.dirty = "1";
    }
  } catch (error) {
    showToast(error.message);
  }
}

function toggleMigrate() {
  const body = byId("migrate-body");
  const open = body.classList.toggle("hidden") === false;
  byId("migrate-toggle").setAttribute("aria-expanded", String(open));
  byId("migrate-toggle").textContent = open ? "Close" : "Migrate";
  if (open) body.scrollIntoView({behavior: "smooth", block: "nearest"});
}

document.querySelectorAll(".dest-card").forEach((card) => {
  const secret = card.querySelector("[data-secret]");
  if (secret) secret.dataset.placeholder = secret.placeholder;
  card.querySelectorAll("input, select").forEach((input) => {
    input.addEventListener("input", () => { card.dataset.dirty = "1"; });
    input.addEventListener("change", () => { card.dataset.dirty = "1"; });
  });
  card.querySelector(".dest-save").addEventListener("click", async () => {
    try { await saveDest(card); } catch (error) { showToast(error.message); }
  });
  card.querySelector(".dest-test").addEventListener("click", () => testDest(card));
  card.querySelectorAll(".dest-browse").forEach((button) => button.addEventListener("click", (event) => {
    event.preventDefault();
    browseDest(card, button.dataset.browse);
  }));
});
byId("migrate-toggle").addEventListener("click", toggleMigrate);
byId("migrate-target").addEventListener("change", (event) => showDest(event.target.value));
try {
  const remembered = localStorage.getItem("veloce.migrateTarget");
  if (remembered && destCard(remembered)) { byId("migrate-target").value = remembered; showDest(remembered); }
} catch (error) { /* storage unavailable */ }
byId("migrate-send").addEventListener("click", sendSelected);
byId("stop-scan").addEventListener("click", async () => {
  byId("stop-scan").disabled = true;
  try {
    const result = await api("/api/qsearch/stop", {method: "POST", body: "{}"});
    showToast(result.stopped ? "Scan stopped." : "No scan was running.", "info");
  } catch (error) {
    showToast(error.message);
  }
  await refreshOverview();
});

initialize();
