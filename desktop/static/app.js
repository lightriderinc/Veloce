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
  dashboard: "Security dashboard",
  qsearch: "qSearch discovery",
  entropy: "Entropy streaming",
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
  setText("entropy-detail", entropy.source || record.entropy_source || "Entropy record unavailable");

  const pqcOk = status.pqc_provider && String(status.pqc_provider).includes("passed");
  setText("pqc-value", snapshot.live ? (pqcOk ? "PASSED" : "UNAVAILABLE") : "NO LIVE DATA");
  setValueState("pqc-value", snapshot.live ? (pqcOk ? "good" : "bad") : "warn");

  const validation = snapshot.validation || {};
  const items = Array.isArray(validation.items) ? validation.items : [];
  const validationList = byId("validation-items");
  validationList.replaceChildren();
  setText("validation-source", snapshot.live ? "Live agent evidence" : "Recorded metadata only");
  if (items.length) {
    items.forEach((item) => {
      let state = "";
      if (item.item === "fips_module") state = item.status_code === 0 && item.sha256_verified_before_load ? "good" : "bad";
      if (item.item === "entropy_source") state = String(item.health || "").startsWith("RCT") ? "good" : "bad";
      if (item.item === "pqc_provider") state = item.self_test === "passed" ? "good" : "bad";
      renderValidationItem(validationList, item.name || String(item.item || "Validation item").replaceAll("_", " "),
        item.self_tests || item.health || item.validation || item.note || item.state,
        item.sha256 || item.certificate || "", state);
    });
  } else {
    renderValidationItem(validationList, "Native agent not connected",
      "Install and start the platform-native Veloce runtime to obtain live self-test, entropy, hash, and approved-mode evidence.", "", "");
    if (record.fips_certificate) {
      renderValidationItem(validationList, "Packaged module record",
        `${record.source_version || "wolfCrypt"}; this record alone does not establish live approved mode.`,
        record.sha256 || record.fips_certificate, "");
    }
  }

  const recordList = byId("module-record");
  recordList.replaceChildren();
  addRecordRow(recordList, "Certificate", certificate);
  addRecordRow(recordList, "Module version", moduleVersion);
  addRecordRow(recordList, "Library", record.library || (items.find((i) => i.item === "fips_module") || {}).library);
  addRecordRow(recordList, "SHA-256", record.sha256 || (items.find((i) => i.item === "fips_module") || {}).sha256);
  addRecordRow(recordList, "Environment", record.operating_environment || "Live platform record unavailable");
  addRecordRow(recordList, "PQC boundary", (snapshot.pqc_record || {}).pqc_inside_fips_boundary === true ? "Inside" : "Outside FIPS v5 boundary");
}

async function refreshFips() {
  byId("refresh-fips").disabled = true;
  try {
    renderFips(await api("/api/fips"));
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

function formatSeedTime(unixSeconds) {
  if (!unixSeconds || unixSeconds <= 0) return "—";
  return new Date(unixSeconds * 1000).toLocaleTimeString();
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

function renderEntropy(snapshot) {
  setText("entropy-message", snapshot.live
    ? "Live view of the randomness that protects your keys."
    : snapshot.message);
  const providers = snapshot.providers || [];
  const local = providers.find((p) => p.name === "lightrider-local") || {};
  const cloud = providers.find((p) => p.name === "cloud-entropy-mixin") || {};
  const live = snapshot.live === true;
  const healthy = live && local.health === "ok";
  const hardware = local.hardware_source === true;
  const blocks = Number(local.seed_blocks_verified || 0);
  const failures = Number(local.seed_health_failures || 0);

  // Flow diagram: plain words, one state per step.
  if (!live) {
    ["flow-source-state", "flow-health-state", "flow-drbg-state", "flow-keys-state"].forEach((id) => setFlowState(id, "No live data", "warn"));
  } else if (!healthy) {
    setFlowState("flow-source-state", hardware ? "Problem" : "OS fallback", "bad");
    setFlowState("flow-health-state", failures > 0 ? "Failed" : "Stopped", "bad");
    setFlowState("flow-drbg-state", "Stopped", "bad");
    setFlowState("flow-keys-state", "Refused", "bad");
  } else {
    setFlowState("flow-source-state", hardware ? "Ready" : "OS fallback", hardware ? "good" : "warn");
    setFlowState("flow-health-state", "Passing", "good");
    setFlowState("flow-drbg-state", "Ready", "good");
    setFlowState("flow-keys-state", "Available", "good");
  }
  setText("flow-source-text", hardware || !live
    ? "Random bits from this computer's processor"
    : "Operating system randomness (no strength claim)");
  setText("flow-health-text", live ? `${blocks} blocks checked, ${failures} failures` : "Every block is tested before use");
  setText("flow-drbg-text", live && local.last_seed_unix ? `Last refreshed ${formatSeedTime(local.last_seed_unix)}` : "Certified generator, refreshed from the source");

  // Metric cards.
  setText("src-value", live ? (healthy ? (hardware ? "Ready" : "OS fallback") : "Problem") : "No live data");
  setValueState("src-value", live ? (healthy ? (hardware ? "good" : "warn") : "bad") : "warn");
  setText("src-detail", live ? (hardware ? "Processor hardware (RDSEED)" : "Operating system randomness, no strength claim") : "Awaiting live status");
  setText("health-value", live ? (healthy ? "Passing" : "Failed") : "No live data");
  setValueState("health-value", live ? (healthy ? "good" : "bad") : "warn");
  setText("health-detail", live ? `${blocks} blocks checked · ${failures} failures` : "Blocks checked before use");
  setText("drbg-value", live ? (healthy ? "Ready" : "Stopped") : "No live data");
  setValueState("drbg-value", live ? (healthy ? "good" : "bad") : "warn");
  setText("drbg-detail", live ? `Last refresh ${formatSeedTime(local.last_seed_unix)}` : "Last refresh time");

  // Cloud entropy.
  const emsEnabled = cloud.ems_mode === "enabled";
  const mixinOn = cloud.state === "on";
  const mixed = Number(cloud.packets_mixed || 0);
  const rejected = Number(cloud.packets_rejected || 0);
  let cloudLabel = "Off";
  let cloudState = "off";
  let cloudDetail = "Optional extra input";
  if (live && mixinOn) {
    if (mixed > 0 && !cloud.last_error) {
      cloudLabel = "Connected"; cloudState = "good";
      cloudDetail = `Last packet ${formatAge(cloud.last_mixin_unix)} · quality ${cloud.last_quality_score}`;
    } else if (mixed > 0) {
      cloudLabel = "Retrying"; cloudState = "warn";
      cloudDetail = cloud.last_error;
    } else if (cloud.last_error) {
      cloudLabel = "Problem"; cloudState = "bad";
      cloudDetail = cloud.last_error;
    } else {
      cloudLabel = "Connecting"; cloudState = "warn";
      cloudDetail = "Waiting for the first packet";
    }
  }
  setFlowState("flow-cloud-state", cloudLabel, cloudState);
  setText("cloud-value", live ? cloudLabel : "No live data");
  setValueState("cloud-value", live ? (cloudState === "off" ? "" : cloudState) : "warn");
  setText("cloud-detail", live ? cloudDetail : "Optional extra input");

  setText("mixin-state", mixinOn ? "on" : "off");
  const toggle = byId("mixin-toggle");
  toggle.checked = mixinOn;
  toggle.disabled = !live;
  setText("mixin-label", mixinOn ? "Cloud entropy on" : "Cloud entropy off");
  const mixinRecord = byId("mixin-record");
  mixinRecord.replaceChildren();
  addRecordRow(mixinRecord, "Service", cloud.endpoint || "Lightrider EMS");
  addRecordRow(mixinRecord, "Status", live ? (emsEnabled ? (mixinOn ? cloudLabel : "Connected, mix-in off") : "Off") : "No live data");
  addRecordRow(mixinRecord, "Packets received", live ? String(mixed) : "");
  addRecordRow(mixinRecord, "Packets rejected", live ? String(rejected) : "");
  addRecordRow(mixinRecord, "Last packet", cloud.last_mixin_unix ? `${formatSeedTime(cloud.last_mixin_unix)} (${formatAge(cloud.last_mixin_unix)})` : "None yet");
  addRecordRow(mixinRecord, "Quality score", mixed > 0 ? `${cloud.last_quality_score} / 100` : "");
  addRecordRow(mixinRecord, "Verified with", cloud.verification_alg);
  addRecordRow(mixinRecord, "Counts toward strength", "No. Extra input only; the hardware source stays the seed.");

  // Technical details (for auditors), collapsed by default.
  const specs = byId("entropy-specs");
  specs.replaceChildren();
  addRecordRow(specs, "Provider", local.name || "lightrider-local");
  addRecordRow(specs, "Source kind", local.source_kind);
  addRecordRow(specs, "Construction", local.rbg_construction);
  addRecordRow(specs, "Health tests", local.health_tests);
  addRecordRow(specs, "Generator", local.drbg);
  addRecordRow(specs, "Bytes checked", live ? String(local.seed_bytes_verified) : "");
  addRecordRow(specs, "Strength claim", local.security_strength_claim);
  addRecordRow(specs, "ESV certified", local.esv_certified === false ? "No" : "");
  addRecordRow(specs, "Cloud mixing method", cloud.mixing_method);
  addRecordRow(specs, "Cloud policy", cloud.policy);
  addRecordRow(specs, "Cloud interval", cloud.interval_s ? `${cloud.interval_s} s, ${cloud.packet_bytes} bytes` : "");
  addRecordRow(specs, "Last verification", cloud.last_verification);
}

async function refreshEntropy() {
  byId("refresh-entropy").disabled = true;
  try {
    renderEntropy(await api("/api/entropy"));
  } catch (error) {
    showToast(error.message);
  } finally {
    byId("refresh-entropy").disabled = false;
  }
}

async function toggleMixin() {
  const toggle = byId("mixin-toggle");
  toggle.disabled = true;
  try {
    await api("/api/entropy/mixin", {method: "POST", body: JSON.stringify({enabled: toggle.checked})});
    showToast(toggle.checked ? "Cloud entropy on. The first packet arrives within a few seconds." : "Cloud entropy off.", "success");
  } catch (error) {
    toggle.checked = !toggle.checked;
    showToast(error.message);
  } finally {
    toggle.disabled = false;
    await refreshEntropy();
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

function noteItem(title, detail, code) {
  const item = document.createElement("li");
  const heading = document.createElement("span"); heading.className = "note-title"; heading.textContent = title;
  item.append(heading);
  if (detail) { const text = document.createElement("span"); text.className = "note-detail"; text.textContent = detail; item.append(text); }
  if (code) { const mono = document.createElement("span"); mono.className = "note-code"; mono.textContent = code; item.append(mono); }
  return item;
}

const REPORT_FILE_NOTES = {
  "findings.json": "Canonical findings",
  "findings.csv": "Tabular findings",
  "cbom.cdx.json": "CycloneDX 1.6 CBOM",
  "evaluation.json": "Assets, priorities and readiness",
  "m2302-inventory.json": "OMB M-23-02 inventory",
  "executive-summary.txt": "Client-facing summary",
  "workbook-discovery-findings.csv": "Light Rider CBOM workbook, Discovery Findings",
  "workbook-scanning-log.csv": "Light Rider CBOM workbook, Scanning Log",
  "qsearch-run.log": "Run detail",
};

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
  setText("license-detail", [`Key ${license.key_hint}`, checked, license.endpoint].filter(Boolean).join(" · "));
}

function renderFolders(folders) {
  const list = byId("watch-folders");
  list.replaceChildren();
  const host = document.createElement("li");
  const hostPath = document.createElement("span"); hostPath.className = "folder-path"; hostPath.textContent = "This computer";
  const hostKind = document.createElement("span"); hostKind.className = "folder-kind"; hostKind.textContent = "Installed crypto libraries, system certificates, SSH and TLS configuration, running processes";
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
  let status = "Automatic discovery starts when Veloce Desktop opens.";
  if (!available) status = "qSearch is not bundled with this desktop build.";
  else if (running) status = result ? "Scanning now. The previous results stay visible until the run completes." : "Scanning this computer for the first time.";
  else if (discovery.state === "failed") status = `The last run failed: ${discovery.error}`;
  else if (result) {
    const next = discovery.next_due_unix ? ` Next automatic run ${new Date(discovery.next_due_unix * 1000).toLocaleString()}.` : "";
    status = `Last run ${formatAge(result.generated_unix) || "just now"}: ${result.scan_root}.${next}`;
  }
  if ((discovery.skipped_folders || []).length) status += ` Skipped (not found): ${discovery.skipped_folders.join(", ")}.`;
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
    ? `${counts.pqc_ready || 0} PQC-ready of ${(counts.pqc_ready || 0) + (counts.quantum_vulnerable || 0)} classified findings`
    : "No classified findings in scope");
  setText("vulnerable-count", counts.quantum_vulnerable || 0);
  setText("vulnerable-detail", `${counts.high_risk || 0} high risk · ${counts.total || 0} findings in total`);
  setText("p1-count", priorities.P1 || 0);
  setText("priority-detail", `Priority 1 · then ${priorities.P2 || 0} at priority 2, ${priorities.P3 || 0} at priority 3`);
  setText("pqc-count", counts.pqc_ready || 0);

  const cbom = result.cbom || {};
  setText("cbom-note", `${cbom.components || 0} components · ${cbom.format || "CycloneDX"} ${cbom.spec_version || ""}`.trim());
  const cbomBody = byId("cbom-body");
  cbomBody.replaceChildren();
  (result.assets || []).forEach((asset) => {
    const row = document.createElement("tr");
    const name = document.createElement("td");
    const title = document.createElement("span"); title.className = "asset-name"; title.textContent = asset.name;
    const sub = document.createElement("span"); sub.className = "asset-sub"; sub.textContent = (asset.services || []).join("; ");
    name.append(title, sub);
    name.title = (asset.locations || []).join("\n");
    row.append(name, cell(asset.asset_type),
      chipCell(asset.classification, `classification ${classificationClass(asset.classification)}`),
      priorityCell(asset.priority), cell(String(asset.occurrences)), cell(asset.target || "—"));
    cbomBody.append(row);
  });

  const blind = byId("blind-spots");
  blind.replaceChildren();
  const blindSpots = result.blind_spots || [];
  setText("blind-note", blindSpots.length ? `${blindSpots.length} reported` : "None reported");
  if (blindSpots.length) blindSpots.forEach((item) => blind.append(noteItem(item.asset, item.limitation)));
  else blind.append(noteItem("No coverage limitation was reported for this run.", "Collectors that are not implemented on this platform are listed in the known-limitations statement."));

  const files = byId("report-files");
  files.replaceChildren();
  (result.outputs || []).forEach((name) => {
    const item = document.createElement("li");
    const strong = document.createElement("strong"); strong.textContent = name;
    const span = document.createElement("span"); span.textContent = REPORT_FILE_NOTES[name] || "";
    item.append(strong, span);
    files.append(item);
  });

  const chart = byId("algorithm-chart");
  chart.replaceChildren();
  const max = Math.max(1, ...result.top_algorithms.map((item) => item.count));
  result.top_algorithms.forEach((item) => {
    const row = document.createElement("div"); row.className = "bar-row";
    const label = document.createElement("span"); label.className = "bar-label"; label.textContent = item.algorithm; label.title = item.algorithm;
    const track = document.createElement("div"); track.className = "bar-track";
    const fill = document.createElement("div");
    const widthBucket = Math.max(10, Math.ceil((item.count / max * 100) / 10) * 10);
    fill.className = `bar-fill width-${widthBucket}`;
    track.append(fill);
    const count = document.createElement("span"); count.className = "bar-count"; count.textContent = item.count;
    row.append(label, track, count); chart.append(row);
  });

  const runtime = byId("runtime-records");
  runtime.replaceChildren();
  const records = result.runtime_records || [];
  setText("runtime-note", records.length ? "Merged from the agent" : "Agent not running");
  if (records.length) records.forEach((record) => runtime.append(noteItem(
    [record.component, record.version].filter(Boolean).join(" · "), record.facts,
    [record.library, record.sha256].filter(Boolean).join("  "))));
  else runtime.append(noteItem("No runtime records in this report.", "The Veloce agent adds its own module, provider and entropy records when it is running."));

  setText("findings-note", result.findings_truncated ? `First ${result.findings.length} of ${result.counts.total}` : `${result.counts.total} findings`);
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
    showToast("API key active. Discovery has started.", "success");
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
  ["kex-result", "kex-tamper", "kex-time", "kex-entropy"].forEach((id) => { setText(id, "—"); setValueState(id, ""); });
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
    const context = run.context || {};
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
    setText("kex-result-detail", `SHA-256 ${shortPrint(decaps.shared_secret_sha256)} on both sides`);
    addKexStep(tamper, "Alice", transcript.tamper_rejected ? "A different value: the altered ciphertext is rejected" : "The original secret: tampering was not detected");
    setText("kex-tamper", transcript.tamper_rejected ? "Rejected" : "Not detected");
    setValueState("kex-tamper", transcript.tamper_rejected ? "good" : "bad");
    setText("kex-tamper-detail", `One ciphertext bit flipped gives ${shortPrint(tamper.shared_secret_sha256)}`);
    setText("kex-time", formatMicros(keygen.elapsed_us + encaps.elapsed_us + decaps.elapsed_us));
    const hardware = context.entropy_source_kind === "cpu-rdseed";
    setText("kex-entropy", context.entropy_healthy ? (hardware ? "RDSEED" : "OS DRBG") : "Unknown");
    setValueState("kex-entropy", context.entropy_healthy ? (hardware ? "good" : "warn") : "warn");
    setText("kex-entropy-detail", context.approved_mode ? "FIPS random generator, approved mode on" : "FIPS random generator");
    setText("kex-boundary", `${transcript.algorithm} (${transcript.standard}) is provided ${context.pqc_inside_fips_boundary ? "inside" : "beside"} the FIPS 140-3 boundary of certificate #4718. Keys and secrets are shown only as SHA-256 fingerprints; the private key stayed in the agent and was released after the run.`);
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
      setText("kex-message", "The key exchange needs the Veloce runtime (agent and PQC provider), which is not packaged in this release.");
    }
  } catch (error) {
    showToast(error.message);
  }
  await refreshOverview();
  await refreshFips();
  await refreshEntropy();
}

document.querySelectorAll(".nav-item").forEach((item) => item.addEventListener("click", () => switchPage(item.dataset.page)));
byId("refresh-fips").addEventListener("click", refreshFips);
byId("run-self-test").addEventListener("click", runSelfTests);
byId("refresh-entropy").addEventListener("click", refreshEntropy);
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
