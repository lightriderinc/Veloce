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

function renderValidationItem(container, title, detail, code, state) {
  const row = document.createElement("div");
  row.className = "validation-item";
  const dot = document.createElement("span");
  dot.className = `status-dot ${state || ""}`;
  const copy = document.createElement("div");
  const heading = document.createElement("strong");
  const description = document.createElement("p");
  const evidence = document.createElement("code");
  heading.textContent = title;
  description.textContent = detail || "No detail reported";
  evidence.textContent = code || "";
  copy.append(heading, description);
  row.append(dot, copy, evidence);
  container.append(row);
}

function renderFips(snapshot) {
  const livePill = document.querySelector(".live-pill");
  livePill.classList.toggle("live", snapshot.live && snapshot.approved_mode);
  livePill.classList.toggle("failed", snapshot.live && !snapshot.approved_mode);
  setText("live-label", snapshot.live ? (snapshot.approved_mode ? "Agent healthy" : "Agent degraded") : "Agent unavailable");
  setText("fips-message", snapshot.message);

  setText("approved-value", snapshot.live ? (snapshot.approved_mode ? "ON" : "OFF") : "UNAVAILABLE");
  setValueState("approved-value", snapshot.approved_mode ? "good" : (snapshot.live ? "bad" : "warn"));
  setText("approved-detail", snapshot.live ? `Runtime state: ${snapshot.state}` : "Requires the native agent");

  const status = snapshot.status || {};
  const version = snapshot.version || {};
  const record = snapshot.fips_record || {};
  const certificate = version.fips_certificate || record.fips_certificate || "Not reported";
  const moduleVersion = version.fips_module_version || record.fips_module_version || "Unknown version";
  setText("fips-value", certificate);
  setValueState("fips-value", snapshot.approved_mode ? "good" : "warn");
  setText("fips-detail", `wolfCrypt module ${moduleVersion}`);

  const entropy = status.entropy || {};
  setText("entropy-value", snapshot.live ? (entropy.healthy ? "HEALTHY" : "FAILED") : "NO LIVE DATA");
  setValueState("entropy-value", snapshot.live ? (entropy.healthy ? "good" : "bad") : "warn");
  setText("entropy-detail", snapshot.live ? (entropy.healthy ? "Health tests passing" : "Health tests failed") : "Requires the native agent");

  const pqcOk = status.pqc_provider && String(status.pqc_provider).includes("passed");
  setText("pqc-value", snapshot.live ? (pqcOk ? "PASSED" : "UNAVAILABLE") : "NO LIVE DATA");
  setValueState("pqc-value", snapshot.live ? (pqcOk ? "good" : "bad") : "warn");

  const validation = snapshot.validation || {};
  const items = Array.isArray(validation.items) ? validation.items : [];
  const validationList = byId("validation-items");
  validationList.replaceChildren();
  setText("validation-source", snapshot.live ? "Live agent evidence" : "Recorded metadata only");
  if (items.length) {
    // One short line per check; hashes and environment are in the Module panel.
    const find = (name) => items.find((i) => i.item === name);
    const check = (title, ok, pass, fail) => renderValidationItem(validationList, title, ok ? pass : fail, "", ok ? "good" : "bad");
    const mod = find("fips_module");
    const ent = find("entropy_source");
    const pqc = find("pqc_provider");
    if (mod) check("FIPS 140-3 module", mod.status_code === 0 && mod.sha256_verified_before_load, "Hash verified, self-tests passed", "Hash or self-test failure");
    if (ent) check("Entropy source", String(ent.health || "").startsWith("RCT"), "Health tests passing", "Health tests failed");
    if (pqc) check("PQC provider", pqc.self_test === "passed", "Self-test passed", "Self-test failed");
    if (find("operational_environment")) renderValidationItem(validationList, "Operating environment", "Compare with the tested list of certificate #4718", "", "");
  } else {
    renderValidationItem(validationList, "Native agent not connected",
      "Start the Veloce runtime to obtain live evidence.", "", "");
    if (record.fips_certificate) {
      renderValidationItem(validationList, "Packaged module record",
        `${record.source_version || "wolfCrypt"}; this record alone does not establish live approved mode.`,
        record.sha256 || record.fips_certificate, "");
    }
  }

  const recordList = byId("module-record");
  recordList.replaceChildren();
  addRecordRow(recordList, "Library", record.library || (items.find((i) => i.item === "fips_module") || {}).library);
  addRecordRow(recordList, "SHA-256", record.sha256 || (items.find((i) => i.item === "fips_module") || {}).sha256);
  addRecordRow(recordList, "Environment", record.operating_environment || "Live platform record unavailable");
  addRecordRow(recordList, "PQC boundary", (snapshot.pqc_record || {}).pqc_inside_fips_boundary === true ? "Inside the FIPS boundary" : "Outside the FIPS boundary of certificate #4718");
}

async function refreshFips() {
  byId("refresh-fips").disabled = true;
  try {
    renderFips(await api("/api/fips"));
    await refreshCloud();
  } catch (error) {
    showToast(error.message);
  } finally {
    byId("refresh-fips").disabled = false;
  }
}

async function runSelfTests() {
  const button = byId("run-self-test");
  button.disabled = true;
  button.textContent = "Running…";
  try {
    const result = await api("/api/fips/self-test", {method: "POST", body: "{}"});
    byId("self-test-panel").classList.remove("hidden");
    setText("self-test-output", JSON.stringify(result, null, 2));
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
  setText("mixin-label", on ? "Cloud entropy on" : "Cloud entropy off");
  let detail = "Optional input from Lightrider EMS";
  if (!live) detail = "Requires the native agent";
  else if (on && cloud.last_error) detail = mixed > 0 ? `Retrying: ${cloud.last_error}` : `Problem: ${cloud.last_error}`;
  else if (on && mixed > 0) detail = `Connected, last packet ${formatAge(cloud.last_mixin_unix)}`;
  else if (on) detail = "Connecting";
  setText("mixin-detail", detail);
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
  let status = "Discovery starts when Veloce Desktop opens.";
  if (!available) status = "qSearch is not included in this build.";
  else if (running) status = "Scanning now.";
  else if (discovery.state === "failed") status = `The last run failed: ${discovery.error}`;
  else if (result) {
    const next = discovery.next_due_unix ? ` Next run ${new Date(discovery.next_due_unix * 1000).toLocaleString()}.` : "";
    status = `Last run ${formatAge(result.generated_unix) || "just now"}.${next}`;
  }
  if ((discovery.skipped_folders || []).length) status += ` Not found: ${discovery.skipped_folders.join(", ")}.`;
  setText("discovery-status", status);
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
  setText("cbom-note", `${cbom.components || 0} assets · ${cbom.format || "CycloneDX"} ${cbom.spec_version || ""}`.trim());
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

function resetKex() {
  ["kex-alice", "kex-bob", "kex-steps"].forEach((id) => byId(id).replaceChildren());
  ["kex-msg-pk", "kex-msg-ct"].forEach((id) => byId(id).classList.remove("sent"));
  setText("kex-msg-pk-detail", "Alice to Bob");
  setText("kex-msg-ct-detail", "Bob to Alice");
  setFlowState("kex-alice-state", "Waiting", "");
  setFlowState("kex-bob-state", "Waiting", "");
  ["kex-result", "kex-tamper", "kex-time"].forEach((id) => { setText(id, "—"); setValueState(id, ""); });
}

function addKexStep(step, party, output) {
  const row = document.createElement("tr");
  row.append(cell(String(step.step)), cell(party), cell(step.operation), cell(formatMicros(step.elapsed_us)), cell(output));
  byId("kex-steps").append(row);
}

async function runKeyExchange() {
  if (kexRunning) return;
  kexRunning = true;
  const button = byId("run-kex");
  button.disabled = true;
  button.textContent = "Running…";
  resetKex();
  setText("kex-note", "Running");
  try {
    const run = await api("/api/kex/run", {method: "POST", body: "{}"});
    const transcript = run.transcript;
    const [keygen, encaps, decaps, tamper] = transcript.steps;
    const pause = 520;

    setFlowState("kex-alice-state", "Key pair ready", "good");
    addRecordRow(byId("kex-alice"), "Private key", "Held by the agent");
    addRecordRow(byId("kex-alice"), "Public key", `${keygen.public_key_bytes} bytes · ${shortPrint(keygen.public_key_sha256)}`);
    addKexStep(keygen, "Alice", `Public key, ${keygen.public_key_bytes} bytes`);
    await sleep(pause);

    byId("kex-msg-pk").classList.add("sent");
    setText("kex-msg-pk-detail", `${keygen.public_key_bytes} bytes · Alice to Bob`);
    await sleep(pause);

    setFlowState("kex-bob-state", "Secret derived", "good");
    addRecordRow(byId("kex-bob"), "Received", `Public key ${shortPrint(keygen.public_key_sha256)}`);
    addRecordRow(byId("kex-bob"), "Ciphertext", `${encaps.ciphertext_bytes} bytes · ${shortPrint(encaps.ciphertext_sha256)}`);
    addRecordRow(byId("kex-bob"), "Shared secret", `${encaps.shared_secret_bytes} bytes · ${shortPrint(encaps.shared_secret_sha256)}`);
    addKexStep(encaps, "Bob", `Ciphertext, ${encaps.ciphertext_bytes} bytes, and a ${encaps.shared_secret_bytes}-byte secret`);
    await sleep(pause);

    byId("kex-msg-ct").classList.add("sent");
    setText("kex-msg-ct-detail", `${encaps.ciphertext_bytes} bytes · Bob to Alice`);
    await sleep(pause);

    setFlowState("kex-alice-state", "Secret derived", "good");
    addRecordRow(byId("kex-alice"), "Received", `Ciphertext ${shortPrint(encaps.ciphertext_sha256)}`);
    addRecordRow(byId("kex-alice"), "Shared secret", `${decaps.shared_secret_bytes} bytes · ${shortPrint(decaps.shared_secret_sha256)}`);
    addKexStep(decaps, "Alice", `The same ${decaps.shared_secret_bytes}-byte secret`);
    await sleep(pause);

    setText("kex-result", transcript.secrets_match ? "Match" : "Mismatch");
    setValueState("kex-result", transcript.secrets_match ? "good" : "bad");
    setText("kex-result-detail", `SHA-256 ${shortPrint(decaps.shared_secret_sha256)}`);
    addKexStep(tamper, "Alice", transcript.tamper_rejected ? "A different value: altered ciphertext rejected" : "The original secret: tampering not detected");
    setText("kex-tamper", transcript.tamper_rejected ? "Rejected" : "Not detected");
    setValueState("kex-tamper", transcript.tamper_rejected ? "good" : "bad");
    setText("kex-tamper-detail", "One ciphertext bit flipped");
    setText("kex-time", formatMicros(keygen.elapsed_us + encaps.elapsed_us + decaps.elapsed_us));
    setText("kex-note", `${transcript.algorithm} · ${new Date().toLocaleTimeString()}`);
  } catch (error) {
    setText("kex-note", "Not available");
    setText("kex-message", error.message);
    showToast(error.message);
  } finally {
    kexRunning = false;
    button.disabled = false;
    button.textContent = "Run key exchange";
  }
}

async function initialize() {
  if (!token) { showToast("The desktop security token is missing. Restart Veloce Desktop."); return; }
  try {
    const info = await api("/api/platform");
    setText("platform-label", `${info.platform} ${info.machine}\nVeloce Desktop ${info.app_version}`);
    if (!info.veloce_cli_available) {
      byId("run-kex").disabled = true;
      setText("kex-message", "Not available: this build does not include the Veloce runtime.");
    }
  } catch (error) {
    showToast(error.message);
  }
  await refreshOverview();
  await refreshFips();
}

document.querySelectorAll(".nav-item").forEach((item) => item.addEventListener("click", () => switchPage(item.dataset.page)));
byId("refresh-fips").addEventListener("click", refreshFips);
byId("run-self-test").addEventListener("click", runSelfTests);
byId("mixin-toggle").addEventListener("change", toggleMixin);
byId("activate-key").addEventListener("click", activateKey);
byId("api-key").addEventListener("keydown", (event) => { if (event.key === "Enter") activateKey(); });
byId("check-key").addEventListener("click", () => licenseAction("/api/license/check"));
byId("remove-key").addEventListener("click", () => licenseAction("/api/license/remove", "API key removed. qSearch is locked."));
byId("choose-folder").addEventListener("click", chooseFolder);
byId("rescan").addEventListener("click", rescan);
byId("run-kex").addEventListener("click", runKeyExchange);
byId("open-report").addEventListener("click", async () => {
  try { await api("/api/qsearch/open-report", {method: "POST", body: "{}"}); }
  catch (error) { showToast(error.message); }
});
byId("quit-button").addEventListener("click", async () => {
  try { await api("/api/shutdown", {method: "POST", body: "{}"}); }
  finally { document.body.textContent = "Veloce Desktop has stopped. You may close this tab."; }
});

initialize();
