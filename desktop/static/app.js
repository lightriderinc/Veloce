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
  if (value === "pqc-ready") return "ready";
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

function renderFolders(folders) {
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
}

function renderDiscovery(discovery, result, available) {
  const running = discovery.state === "running";
  byId("scan-progress").classList.toggle("hidden", !running);
  byId("rescan").disabled = running || !available;
  byId("open-report").disabled = !result;
  let status = "The first scan starts when the API key is active.";
  if (!available) status = "qSearch is not included in this build.";
  else if (running) status = "Scanning now.";
  else if (discovery.state === "failed") status = `The last run failed: ${discovery.error}`;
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
  let next = "Automatic scans are off. Use Scan now.";
  if (schedule.enabled) {
    const due = schedule.next_due_unix * 1000;
    next = !due ? "" : (due <= Date.now() ? "Next scan: now" : `Next scan: ${new Date(due).toLocaleString()}`);
  }
  setText("schedule-next", next);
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

function renderReport(result) {
  byId("scan-results").classList.toggle("hidden", !result);
  if (!result || result.generated_unix === lastReportStamp) return;
  lastReportStamp = result.generated_unix;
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

  const cbom = result.cbom || {};
  setText("cbom-note", `${counts.assets || 0} assets · ${cbom.format || "CycloneDX"} ${cbom.spec_version || ""}`.trim());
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

  setText("findings-note", result.findings_truncated ? `First ${result.findings.length} of ${result.counts.total}` : String(result.counts.total));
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
      renderFolders(overview.watch_folders || []);
      renderSchedule(overview.schedule);
      renderDiscovery(overview.discovery, overview.result, overview.qsearch_available);
      renderReport(overview.result);
      if (overview.discovery.state === "running") delay = 1500;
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

async function changeFolder(action, path) {
  try {
    await api("/api/qsearch/folders", {method: "POST", body: JSON.stringify({action, path})});
  } catch (error) {
    showToast(error.message);
  }
  await refreshOverview();
}

async function chooseFolder() {
  byId("choose-folder").disabled = true;
  try {
    const result = await api("/api/qsearch/select-directory", {method: "POST", body: "{}"});
    if (result.path) await changeFolder("add", result.path);
  } catch (error) {
    showToast(error.message);
  } finally {
    byId("choose-folder").disabled = false;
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
byId("choose-folder").addEventListener("click", chooseFolder);
byId("rescan").addEventListener("click", rescan);
byId("schedule-enabled").addEventListener("change", toggleSchedule);
byId("schedule-save").addEventListener("click", saveSchedule);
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

initialize();
