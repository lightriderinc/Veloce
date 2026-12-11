// Veloce qSearch (spec 4): cryptographic discovery engine. Source-code and
// certificate collectors with Lightrider-owned normalization,
// classification, CBOM generation, risk prioritization and reporting.
// Fully offline; runs outside the FIPS boundary; std-only build.
mod cbom;
mod context;
mod evaluation;
mod hostinfo;
mod inventory;
mod json;
mod patterns;
mod sha256;
mod system;
mod wincng;
mod workbook;
mod x509;

use json::J;
use patterns::{find_matches, PATTERNS, SOURCE_EXTS};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const VERSION: &str = "1.4.0";
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
// Bytes read from a file of unknown type to decide whether it is PEM text.
const SNIFF_BYTES: usize = 8192;

// Relevance rules of the source collector (spec 4.8). A file is read in
// full only when its name says it can hold source code, configuration, or
// PEM material. Everything else is skipped without being opened, except a
// file of unknown type, whose first SNIFF_BYTES decide.

// Text containers of certificates and keys.
const PEM_EXTS: &[&str] = &["pem", "crt", "cer", "key", "csr", "pub", "p7b", "p7c", "ca-bundle"];

// Never source or PEM text: media, archives, executables, documents, data.
const SKIP_EXTS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "bmp", "ico", "icns", "tif", "tiff", "webp", "heic", "psd",
    "svg", "mp3", "wav", "flac", "ogg", "m4a", "aac", "mp4", "mov", "avi", "mkv", "webm",
    "zip", "gz", "tgz", "bz2", "xz", "zst", "7z", "rar", "tar", "jar", "war", "whl", "deb",
    "rpm", "msi", "dmg", "iso", "cab", "apk", "exe", "dll", "so", "dylib", "a", "o", "obj",
    "lib", "bin", "class", "pyc", "pyo", "wasm", "node", "pdb", "pdf", "doc", "docx", "xls",
    "xlsx", "ppt", "pptx", "odt", "ods", "odp", "epub", "ttf", "otf", "woff", "woff2", "eot",
    "db", "sqlite", "sqlite3", "mdb", "parquet", "npy", "npz", "pkl", "h5", "pt", "onnx",
    "lock", "map", "log", "csv", "tsv", "html", "htm", "css", "ipynb", "po", "mo",
];

// Directories that hold dependencies, caches, or build output, never the
// scanned party's own source. Compared case-insensitively.
const SKIP_DIRS: &[&str] = &[
    ".git", ".hg", ".svn", "node_modules", "target", "__pycache__", ".venv", "venv", ".tox",
    "build", "dist", ".cache", ".npm", ".yarn", ".pnpm-store", ".cargo", ".rustup", ".gradle",
    ".m2", ".nuget", ".conda", "site-packages", "dist-packages", ".next", ".nuxt",
    ".terraform", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".idea", ".vscode",
    "pods", "deriveddata", ".trash", "$recycle.bin", "appdata", "library",
    "system volume information",
];

#[derive(Default)]
struct Stats {
    files_seen: u64,
    files_scanned: u64,
    skipped_large: u64,
    skipped_binary: u64,
    // Not opened, or closed after the first SNIFF_BYTES: not a relevant type.
    skipped_irrelevant: u64,
    // Earlier qSearch report folders and Veloce's own export files: they
    // name every algorithm they found and would be counted again.
    skipped_report_dirs: u64,
    skipped_user_dirs: u64, // folders the client chose to skip (--skip)
    skipped_self_dirs: u64, // Veloce's own code, packages and installs
    skipped_own_files: u64,
    // Loose scan reports and CBOMs (a findings.json saved alone, a .cdx.json):
    // they list algorithms, they do not use them.
    skipped_report_files: u64,
    self_dir_paths: Vec<String>, // the Veloce folders skipped, for the log
    // Algorithm names found only in comments or documentation.
    mentions: u64,
}

// A folder holding at least REPORT_DIR_THRESHOLD of these names is a
// qSearch report (or a copy of one) and is not scanned.
const REPORT_FILE_NAMES: &[&str] = &[
    "findings.json", "findings.csv", "cbom.cdx.json", "m2302-inventory.json", "evaluation.json",
    "executive-summary.txt", "workbook-discovery-findings.csv", "workbook-scanning-log.csv",
    "qsearch-run.log", "cbom.qsearch.cdx.json", "scan-summary.txt", "changes.json", "tls-check.json",
];
const REPORT_DIR_THRESHOLD: usize = 3;

// Files Veloce Desktop writes into folders that may be scanned.
fn is_own_output(name: &str) -> bool {
    let name = name.to_lowercase();
    name == "veloce-sonar-issues.json" || (name.starts_with("veloce-cbom-") && name.ends_with(".cdx.json"))
}

// A scan report or CBOM saved as a single file, recognised by its content:
// a CycloneDX BOM with cryptographic assets, a findings list carrying
// qSearch-style classifications, or a findings CSV header.
fn is_report_file(ext: &str, text: &str) -> bool {
    match ext {
        "json" => {
            let head: String = text.chars().take(65536).filter(|c| !c.is_whitespace()).collect();
            (head.contains("\"bomFormat\":\"CycloneDX\"")
                && (head.contains("\"cryptoProperties\"") || head.contains("\"cryptographic-asset\"")))
                || (head.contains("\"classification\":")
                    && (head.contains("\"classification\":\"quantum-vulnerable\"")
                        || head.contains("\"classification\":\"pqc-ready\"")))
        }
        "csv" | "txt" => {
            let first = text.lines().next().unwrap_or("").to_lowercase();
            first.contains("algorithm") && first.contains("classification")
        }
        _ => false,
    }
}

#[derive(Clone, Default)]
pub struct Finding {
    pub asset: String, // file path, library, or process
    pub algorithm: String,
    pub service: String,
    pub classification: String, // quantum-vulnerable | pqc-ready | context
    pub risk: String,           // high | medium | info
    pub evidence: String,       // file:line or fingerprint
    pub detail: String,
    pub provenance: String, // spec 4.3 provenance label
    pub confidence: String,
    pub last_observed: u64,
    pub collector: String, // host | source (spec 4.8 automatic mode)
    pub key_bits: u32,     // observed key length; 0 when not observed
    pub cert: Option<x509::CertInfo>, // parsed fields of an X.509 certificate
}

fn banner(quiet: bool) {
    if quiet || std::env::var("VELOCE_NO_BANNER").as_deref() == Ok("1") {
        return;
    }
    eprintln!("qSearch {} | Lightrider Inc Veloce PQC SDK", VERSION);
}

// fs::canonicalize on Windows returns \\?\C:\...; roots are given as C:\...
fn strip_verbatim(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC\\") => PathBuf::from(rest),
        _ => p.to_path_buf(),
    }
}

// Findings from another collector, in the findings.json layout. Entries
// without an asset, algorithm or a known classification are left out.
fn load_extra_findings(path: &Path) -> Vec<Finding> {
    let doc = match fs::read_to_string(path).ok().and_then(|t| json::parse(&t)) {
        Some(d) => d,
        None => return Vec::new(),
    };
    let items = match doc.member("findings") {
        Some(J::Arr(items)) => items,
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    for f in items.iter().take(10_000) {
        let class = f.text("classification");
        if f.text("asset").is_empty()
            || f.text("algorithm").is_empty()
            || !matches!(class.as_str(), "quantum-vulnerable" | "pqc-ready" | "context")
        {
            continue;
        }
        let or = |v: String, d: &str| if v.is_empty() { d.to_string() } else { v };
        out.push(Finding {
            asset: f.text("asset"),
            algorithm: f.text("algorithm"),
            service: or(f.text("cryptographic_service"), "unspecified"),
            classification: class,
            risk: or(f.text("risk"), "info"),
            evidence: f.text("source_of_evidence"),
            detail: f.text("detail"),
            provenance: or(f.text("provenance"), "directly observed"),
            confidence: or(f.text("confidence"), "medium"),
            last_observed: f.text("last_observed_unix").parse().unwrap_or_else(|_| now()),
            collector: or(f.text("collector"), "external"),
            ..Default::default()
        });
    }
    out
}

fn usage() -> ! {
    eprintln!(
        "usage: qsearch scan <path> [--out DIR] \
         [--merge-agent-cbom FILE] [--inventory-profile FILE] [--extra-findings FILE] [--skip DIR]... [--quiet]\n       \
         qsearch system [--out DIR] [--inventory-profile FILE] [--extra-findings FILE] [--quiet]\n       \
         qsearch auto [--root DIR]... [--no-system] [--out DIR] \
         [--merge-agent-cbom FILE] [--inventory-profile FILE] [--extra-findings FILE] [--skip DIR]... [--quiet]"
    );
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut root: Option<PathBuf> = None;
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut out_dir = PathBuf::from("qsearch-out");
    let mut merge_cbom: Option<PathBuf> = None;
    let mut profile_path: Option<PathBuf> = None;
    let mut extra_path: Option<PathBuf> = None;
    let mut skip_paths: Vec<PathBuf> = Vec::new();
    let mut quiet = false;
    let mut with_system = true;
    let mut mode = "scan";
    let mut i = 1;
    if args.len() > 1 && args[1] == "scan" {
        i = 2;
    } else if args.len() > 1 && args[1] == "system" {
        mode = "system";
        i = 2;
    } else if args.len() > 1 && args[1] == "auto" {
        mode = "auto";
        i = 2;
    }
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "--merge-agent-cbom" | "--root" | "--inventory-profile" | "--extra-findings"
            | "--skip"
                if i + 1 >= args.len() =>
            {
                usage()
            }
            "--inventory-profile" => {
                i += 1;
                profile_path = Some(PathBuf::from(&args[i]));
            }
            "--extra-findings" => {
                i += 1;
                extra_path = Some(PathBuf::from(&args[i]));
            }
            "--skip" => {
                i += 1;
                let p = PathBuf::from(&args[i]);
                let p = fs::canonicalize(&p).map(|c| strip_verbatim(&c)).unwrap_or(p);
                skip_paths.push(path_key(&p));
            }
            "--out" => {
                i += 1;
                out_dir = PathBuf::from(&args[i]);
            }
            "--merge-agent-cbom" => {
                i += 1;
                merge_cbom = Some(PathBuf::from(&args[i]));
            }
            "--root" => {
                i += 1;
                roots.push(PathBuf::from(&args[i]));
            }
            "--no-system" => with_system = false,
            "--quiet" | "--json" => quiet = true,
            a if !a.starts_with('-') && root.is_none() => {
                root = Some(PathBuf::from(a));
            }
            _ => {}
        }
        i += 1;
    }
    // Scope: what this run covers. `auto` is the automatic discovery mode
    // (spec 4.8): the host inventory plus every watched folder, one report.
    let scope: String = match mode {
        "system" => root.unwrap_or_else(default_system_root).display().to_string(),
        "auto" => {
            if !with_system && roots.is_empty() {
                usage();
            }
            let mut parts: Vec<String> = Vec::new();
            if with_system {
                parts.push("host inventory".to_string());
            }
            parts.extend(roots.iter().map(|r| r.display().to_string()));
            parts.join("; ")
        }
        _ => match root {
            Some(r) => {
                roots.push(r.clone());
                r.display().to_string()
            }
            None => usage(),
        },
    };
    banner(quiet);
    let _ = SKIP_PATHS.set(skip_paths);

    let started = std::time::Instant::now();
    let started_epoch = now();
    let mut findings: Vec<Finding> = Vec::new();
    let mut stats = Stats::default();
    if mode == "system" || (mode == "auto" && with_system) {
        // Host collector: crypto modules present on this machine
        // (libraries, kernel, SSH, cert stores, configs, processes).
        system::collect(&mut findings);
        stats.files_scanned = findings.len() as u64;
        stats.files_seen = stats.files_scanned;
    }
    if mode != "system" {
        for r in &roots {
            walk(r, &mut stats, &mut |path, stats| {
                scan_file(path, &mut findings, stats);
            });
        }
    }
    // Observations made outside this process, in findings.json form: Veloce
    // Desktop's external TLS check of the client's servers.
    if let Some(path) = extra_path.as_deref() {
        findings.extend(load_extra_findings(path));
    }
    let files_scanned = stats.files_scanned;

    fs::create_dir_all(&out_dir).expect("cannot create output directory");
    let agent_records = merge_cbom.and_then(|p| fs::read_to_string(p).ok());

    write_json(&out_dir, &findings, files_scanned, &scope, mode, &agent_records);
    write_csv(&out_dir, &findings);
    let host_started = std::time::Instant::now();
    let host = hostinfo::collect();
    let host_info_ms = host_started.elapsed().as_millis();
    let eval = evaluation::evaluate(&findings);
    cbom::write(&out_dir, &findings, &eval, &host, &scope, mode, VERSION, now());
    let profile = inventory::Profile::load(profile_path.as_deref());
    inventory::write(&out_dir, &findings, &host, &profile, &scope, mode, VERSION, now());
    evaluation::write(&out_dir, &eval, &scope, mode, VERSION, now());
    write_summary(&out_dir, &findings, files_scanned, &scope, &eval);
    workbook::write_discovery_findings(&out_dir, &findings, VERSION, started_epoch);
    workbook::write_scanning_log(
        &out_dir,
        &findings,
        mode,
        VERSION,
        started_epoch,
        &scope,
        files_scanned,
    );
    write_run_log(
        &out_dir,
        &findings,
        &stats,
        mode,
        &scope,
        started_epoch,
        started.elapsed(),
        agent_records.is_some(),
        host_info_ms,
    );
    if !quiet {
        print_client_summary(&out_dir, &findings, mode);
    }
}

fn default_system_root() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        return std::env::var("SystemDrive")
            .map(|drive| PathBuf::from(format!("{}\\", drive)))
            .unwrap_or_else(|_| PathBuf::from(r"C:\"));
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from("/")
    }
}

// Client-facing output: the findings that matter plus the next commands.
// Runtime detail lives in <out>/qsearch-run.log.
fn print_client_summary(out: &Path, findings: &[Finding], mode: &str) {
    let qv = findings
        .iter()
        .filter(|f| f.classification == "quantum-vulnerable")
        .count();
    let high = findings.iter().filter(|f| f.risk == "high").count();
    let ready = findings
        .iter()
        .filter(|f| f.classification == "pqc-ready")
        .count();
    println!(
        "Findings: {} total | {} quantum-vulnerable | {} high risk | \
              {} PQC-ready",
        findings.len(),
        qv,
        high,
        ready
    );

    let mut top: BTreeMap<&str, usize> = BTreeMap::new();
    for f in findings
        .iter()
        .filter(|f| f.classification == "quantum-vulnerable")
    {
        *top.entry(f.algorithm.as_str()).or_default() += 1;
    }
    let mut entries: Vec<(usize, &str)> = top.into_iter().map(|(k, v)| (v, k)).collect();
    entries.sort_by(|a, b| b.0.cmp(&a.0));
    if !entries.is_empty() {
        println!("\nQuantum-vulnerable, by algorithm:");
        for (count, alg) in entries.iter().take(8) {
            println!("  {:5}  {}", count, alg);
        }
    }

    let o = out.display();
    println!("\nReports in {}/:", o);
    println!("  executive-summary.txt            client summary");
    println!(
        "  workbook-discovery-findings.csv  paste into \
              Light_Rider_CBOM_Template_Updated.xlsx, sheet \
              \"Discovery Findings\""
    );
    println!(
        "  workbook-scanning-log.csv        paste into sheet \
              \"Scanning Log\""
    );
    println!(
        "  findings.json / findings.csv / cbom.cdx.json / evaluation.json / \
              m2302-inventory.json"
    );
    println!("  qsearch-run.log                  runtime detail");

    println!("\nNext commands:");
    if mode == "system" {
        if findings.iter().any(|f| f.service == "coverage limitation") {
            println!(
                "  sudo qsearch system --out {}    # full process \
                      coverage",
                o
            );
        }
        println!(
            "  qsearch scan /etc/ssl/certs --out certs-out    \
                  # per-certificate fingerprints"
        );
    } else if mode == "auto" {
        println!("  qsearch auto --root <dir> --out {}    # add a folder to the run", o);
    } else {
        println!(
            "  qsearch system --out host-inventory    # crypto modules \
                  installed on this host"
        );
    }
    let target = match mode {
        "scan" => " <path>",
        "auto" => " --root <dir>",
        _ => "",
    };
    println!(
        "  veloce cbom > agent-cbom.json && qsearch {}{} \
              --merge-agent-cbom agent-cbom.json    # add agent runtime \
              records",
        mode, target
    );
}

fn write_run_log(
    out: &Path,
    findings: &[Finding],
    stats: &Stats,
    mode: &str,
    scope: &str,
    started_epoch: u64,
    elapsed: std::time::Duration,
    merged: bool,
    host_info_ms: u128,
) {
    let mut log = String::new();
    log.push_str(&format!("qsearch {} run log\n", VERSION));
    log.push_str(&format!("mode: {}\n", mode));
    log.push_str(&format!("root: {}\n", scope));
    log.push_str(&format!(
        "started_unix: {} ({})\n",
        started_epoch,
        workbook::iso_date(started_epoch)
    ));
    log.push_str(&format!("duration_ms: {}\n", elapsed.as_millis()));
    log.push_str(&format!("files_seen: {}\n", stats.files_seen));
    log.push_str(&format!("files_scanned: {}\n", stats.files_scanned));
    log.push_str(&format!(
        "skipped_over_{}MB: {}\n",
        MAX_FILE_BYTES / (1024 * 1024),
        stats.skipped_large
    ));
    log.push_str(&format!(
        "skipped_binary_or_unreadable: {}\n",
        stats.skipped_binary
    ));
    log.push_str(&format!(
        "skipped_not_relevant: {}\n",
        stats.skipped_irrelevant
    ));
    log.push_str(&format!("skipped_report_folders: {}\n", stats.skipped_report_dirs));
    log.push_str(&format!("skipped_chosen_folders: {}\n", stats.skipped_user_dirs));
    log.push_str(&format!("skipped_veloce_folders: {}\n", stats.skipped_self_dirs));
    log.push_str(&format!("skipped_veloce_outputs: {}\n", stats.skipped_own_files));
    log.push_str(&format!("skipped_report_files: {}\n", stats.skipped_report_files));
    for p in stats.self_dir_paths.iter().take(50) {
        log.push_str(&format!("skipped_veloce_folder: {}\n", p));
    }
    log.push_str(&format!("mentions_in_comments_or_docs: {}\n", stats.mentions));
    log.push_str(&format!("findings_total: {}\n", findings.len()));
    for class in ["quantum-vulnerable", "pqc-ready", "context"] {
        log.push_str(&format!(
            "findings_{}: {}\n",
            class.replace('-', "_"),
            findings
                .iter()
                .filter(|f| f.classification == class)
                .count()
        ));
    }
    log.push_str(&format!("agent_records_merged: {}\n", merged));
    // Where the time of a host run went.
    for (name, ms) in system::timings() {
        log.push_str(&format!("collector_ms_{}: {}\n", name, ms));
    }
    log.push_str(&format!("host_info_ms: {}\n", host_info_ms));
    log.push_str(
        "outputs: findings.json findings.csv cbom.cdx.json \
                  m2302-inventory.json m2302-inventory.csv evaluation.json \
                  executive-summary.txt \
                  workbook-discovery-findings.csv workbook-scanning-log.csv\n",
    );
    log.push_str(
        "workbook_reference: \
                  Light_Rider_CBOM_Template_Updated.xlsx\n",
    );
    fs::write(out.join("qsearch-run.log"), log).expect("write qsearch-run.log");
}

// Depth-first walk of regular files. The entry type comes from the
// directory listing (no extra system call per entry). Symbolic links are not
// followed: a link can point outside the chosen folder or form a loop.
// Folders the client chose not to scan (--skip), set once at start.
static SKIP_PATHS: std::sync::OnceLock<Vec<PathBuf>> = std::sync::OnceLock::new();

// Windows paths compare without case; separators are normalized by Path.
fn path_key(p: &Path) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(p.to_string_lossy().to_lowercase().replace('/', "\\"))
    } else {
        p.to_path_buf()
    }
}

fn is_skipped(dir: &Path) -> bool {
    let skip = match SKIP_PATHS.get() {
        Some(s) if !s.is_empty() => s,
        _ => return false,
    };
    let key = path_key(dir);
    skip.iter().any(|s| key.starts_with(s))
}

// Veloce's own folders: its source (the pattern list and test fixtures
// name every algorithm), a qsearch crate, an installed or unpacked
// package. Like an antivirus and its signature files, qSearch does not
// report itself. Only folders found below a scan root: a root the client
// chose is always scanned.
fn is_veloce_folder(dir: &Path, names: &[String]) -> bool {
    let has = |n: &str| names.iter().any(|x| x == n);
    if has("qsearch") && has("desktop")
        && dir.join("qsearch").join("src").join("patterns.rs").is_file()
        && dir.join("desktop").join("veloce_desktop.py").is_file()
    {
        return true;
    }
    if has("cargo.toml") && has("src") && dir.join("src").join("patterns.rs").is_file() {
        if let Ok(manifest) = fs::read_to_string(dir.join("Cargo.toml")) {
            if manifest.lines().any(|l| l.replace(' ', "") == "name=\"qsearch\"") {
                return true;
            }
        }
    }
    (has("veloce.exe") && (has("_internal") || has("qsearch.exe")))
        || (has("bin") && dir.join("bin").join("qsearch.exe").is_file() && dir.join("bin").join("veloce.exe").is_file())
}

fn walk(dir: &Path, stats: &mut Stats, f: &mut impl FnMut(&Path, &mut Stats)) {
    // A root that is itself a Veloce folder was chosen on purpose: scan all of it.
    let names: Vec<String> = fs::read_dir(dir)
        .map(|e| e.flatten().map(|e| e.file_name().to_string_lossy().to_lowercase()).collect())
        .unwrap_or_default();
    let self_skip = !is_veloce_folder(dir, &names);
    walk_at(dir, stats, f, true, self_skip);
}

fn walk_at(dir: &Path, stats: &mut Stats, f: &mut impl FnMut(&Path, &mut Stats), root: bool, self_skip: bool) {
    if is_skipped(dir) {
        stats.skipped_user_dirs += 1;
        return;
    }
    let entries: Vec<fs::DirEntry> = match fs::read_dir(dir) {
        Ok(e) => e.flatten().collect(),
        Err(_) => return,
    };
    let markers = entries
        .iter()
        .filter(|e| REPORT_FILE_NAMES.contains(&e.file_name().to_string_lossy().to_lowercase().as_str()))
        .count();
    if markers >= REPORT_DIR_THRESHOLD {
        stats.skipped_report_dirs += 1;
        return;
    }
    if !root && self_skip {
        let names: Vec<String> =
            entries.iter().map(|e| e.file_name().to_string_lossy().to_lowercase()).collect();
        if is_veloce_folder(dir, &names) {
            stats.skipped_self_dirs += 1;
            stats.self_dir_paths.push(strip_verbatim(dir).display().to_string());
            return;
        }
    }
    for entry in entries {
        let kind = match entry.file_type() {
            Ok(k) => k,
            Err(_) => continue,
        };
        if kind.is_symlink() {
            continue;
        }
        let path = entry.path();
        if kind.is_dir() {
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            walk_at(&path, stats, f, false, self_skip);
        } else if kind.is_file() {
            if is_own_output(&entry.file_name().to_string_lossy()) {
                stats.skipped_own_files += 1;
                continue;
            }
            f(&path, stats);
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn mtime(path: &Path) -> u64 {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or_else(now)
}

// True when the head of a file of unknown type is text that opens a PEM
// block. Reads at most SNIFF_BYTES.
fn head_is_pem(path: &Path) -> bool {
    use std::io::Read;
    let mut head = [0u8; SNIFF_BYTES];
    let n = match fs::File::open(path).and_then(|mut f| f.read(&mut head)) {
        Ok(n) => n,
        Err(_) => return false,
    };
    let head = &head[..n];
    !head.contains(&0) && head.windows(11).any(|w| w == b"-----BEGIN ")
}

fn scan_file(path: &Path, findings: &mut Vec<Finding>, stats: &mut Stats) {
    stats.files_seen += 1;
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let is_source = SOURCE_EXTS.contains(&ext.as_str());
    let is_pem = PEM_EXTS.contains(&ext.as_str());
    if !is_source && !is_pem && SKIP_EXTS.contains(&ext.as_str()) {
        stats.skipped_irrelevant += 1;
        return;
    }
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(_) => {
            stats.skipped_binary += 1;
            return;
        }
    };
    if meta.len() > MAX_FILE_BYTES {
        stats.skipped_large += 1;
        return;
    }
    // Unknown type: read the head only, and continue only for PEM text.
    if !is_source && !is_pem && !head_is_pem(path) {
        stats.skipped_irrelevant += 1;
        return;
    }
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => {
            // binary or unreadable: out of the source collector
            stats.skipped_binary += 1;
            return;
        }
    };
    if is_report_file(&ext, &text) {
        stats.skipped_report_files += 1;
        return;
    }
    stats.files_scanned += 1;

    // Certificate collector: any text file containing PEM blocks.
    if text.contains("-----BEGIN CERTIFICATE-----") {
        scan_pem_certs(path, &text, findings);
    }

    // Names are matched in source files, in certificate files, and in any
    // file holding a PEM private key (server.key, a key without extension).
    if !is_source && !matches!(ext.as_str(), "pem" | "crt" | "cer") && !text.contains("PRIVATE KEY-----") {
        return;
    }

    let observed = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or_else(now);
    let mut comments = context::CommentScanner::new(context::family(&ext));
    for (lineno, line) in text.lines().enumerate() {
        let matches = find_matches(line);
        let mask = comments.scan(line, !matches.is_empty());
        // One finding per pattern and line; a name both used and mentioned
        // on the same line counts as used.
        let mut seen: Vec<(usize, bool)> = Vec::new();
        for m in &matches {
            let mention = mask.get(m.start).copied().unwrap_or(false);
            match seen.iter_mut().find(|(p, _)| *p == m.pattern) {
                Some(entry) => entry.1 &= mention,
                None => seen.push((m.pattern, mention)),
            }
        }
        for (index, mention) in seen {
            let p = &PATTERNS[index];
            // Key material only with the PEM armour ("-----BEGIN RSA PRIVATE
            // KEY"): the bare words in code or a pattern list are no key.
            if p.service == "key material at rest" && !line.contains("-----BEGIN") {
                continue;
            }
            let excerpt = line.trim().chars().take(160).collect::<String>();
            let (classification, risk, provenance, confidence, detail) = if mention {
                stats.mentions += 1;
                let place = if comments.is_documentation() { "documentation" } else { "a comment" };
                (
                    "context",
                    "info",
                    format!("mentioned in {}", place),
                    "low",
                    format!("mentioned only (in {}), not used: {}", place, excerpt),
                )
            } else {
                (
                    p.classification,
                    p.risk,
                    "statically detected".to_string(),
                    "medium",
                    format!("pattern \"{}\": {}", p.needle, excerpt),
                )
            };
            findings.push(Finding {
                asset: path.display().to_string(),
                algorithm: p.algorithm.to_string(),
                service: p.service.to_string(),
                classification: classification.to_string(),
                risk: risk.to_string(),
                evidence: format!("{}:{}", path.display(), lineno + 1),
                detail,
                provenance,
                confidence: confidence.to_string(),
                last_observed: observed,
                collector: "source".to_string(),
                ..Default::default()
            });
        }
    }
}

fn b64_decode(input: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits = 0;
    for &c in input.as_bytes() {
        if c == b'=' || c == b'\n' || c == b'\r' || c == b' ' {
            continue;
        }
        buf = (buf << 6) | u32::from(val(c)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

// Known DER-encoded OIDs searched inside certificates (heuristic SPKI /
// signature detection; provenance "directly observed", spec 4.3).
const OIDS: &[(&[u8], &str, &str)] = &[
    (
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
        "RSA",
        "quantum-vulnerable",
    ),
    (
        &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
        "EC (ECDSA/ECDH)",
        "quantum-vulnerable",
    ),
    (&[0x2b, 0x65, 0x70], "Ed25519", "quantum-vulnerable"),
    (&[0x2b, 0x65, 0x6e], "X25519", "quantum-vulnerable"),
];

fn scan_pem_certs(path: &Path, text: &str, findings: &mut Vec<Finding>) {
    let observed = mtime(path);
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after = &rest[start + 27..];
        let end = match after.find("-----END CERTIFICATE-----") {
            Some(e) => e,
            None => break,
        };
        let body = &after[..end];
        if let Some(der) = b64_decode(body) {
            findings.push(certificate_finding(
                &der,
                path.display().to_string(),
                format!("PEM certificate in {}", path.display()),
                observed,
                "source",
            ));
        }
        rest = &after[end..];
    }
}

// One finding for one DER certificate. The public key algorithm, its length
// and the validity come from the certificate structure; a certificate the
// reader cannot follow falls back to the OID search.
pub fn certificate_finding(
    der: &[u8],
    asset: String,
    detail: String,
    observed: u64,
    collector: &str,
) -> Finding {
    let mut sha = sha256::Sha256::new();
    sha.update(der);
    let fp = sha256::hex(&sha.finalize());
    let cert = x509::parse(der).filter(|c| !c.key_algorithm.is_empty());
    let (alg, class) = match &cert {
        Some(c) => {
            let pqc = ["ML-DSA", "ML-KEM", "SLH-DSA"]
                .iter()
                .any(|p| c.key_algorithm.starts_with(p));
            (
                c.key_algorithm.clone(),
                if pqc { "pqc-ready" } else { "quantum-vulnerable" },
            )
        }
        None => {
            let mut algs: Vec<&str> = Vec::new();
            let mut class = "context";
            for (oid, name, c) in OIDS {
                if der.windows(oid.len()).any(|w| w == *oid) {
                    algs.push(name);
                    if *c == "quantum-vulnerable" {
                        class = "quantum-vulnerable";
                    }
                }
            }
            if algs.is_empty() {
                ("X.509 certificate (unrecognized key type)".to_string(), class)
            } else {
                (algs.join(" + "), class)
            }
        }
    };
    let mut detail = detail;
    if let Some(c) = &cert {
        detail.push_str(&format!("; subject {}", c.subject));
        if c.key_bits > 0 {
            detail.push_str(&format!("; {}-bit key", c.key_bits));
        }
        if !c.not_after.is_empty() {
            detail.push_str(&format!("; valid until {}", c.not_after));
        }
        if !c.signature_algorithm.is_empty() {
            detail.push_str(&format!("; signed with {}", c.signature_algorithm));
        }
    }
    Finding {
        asset,
        algorithm: alg,
        service: "authentication (X.509 certificate)".to_string(),
        classification: class.to_string(),
        risk: match class {
            "quantum-vulnerable" => "medium",
            _ => "info",
        }
        .to_string(),
        evidence: format!("sha256:{}", fp),
        detail,
        provenance: "directly observed".to_string(),
        confidence: "high".to_string(),
        last_observed: observed,
        collector: collector.to_string(),
        key_bits: cert.as_ref().map(|c| c.key_bits).unwrap_or(0),
        cert,
    }
}

fn finding_json(f: &Finding) -> J {
    jobj! {
        "asset" => J::s(&f.asset),
        "algorithm" => J::s(&f.algorithm),
        "cryptographic_service" => J::s(&f.service),
        "classification" => J::s(&f.classification),
        "risk" => J::s(&f.risk),
        "source_of_evidence" => J::s(&f.evidence),
        "detail" => J::s(&f.detail),
        "provenance" => J::s(&f.provenance),
        "confidence" => J::s(&f.confidence),
        "last_observed_unix" => J::Num(f.last_observed as f64),
        "collector" => J::s(&f.collector),
        "priority" => J::s(evaluation::priority(f)),
        "target" => J::s(evaluation::target(f)),
        "key_length_bits" => match inventory::key_bits(f) {
            0 => J::Null,
            bits => J::Num(bits as f64),
        },
        "discovery_type" => J::s(inventory::discovery_type(f)),
        "certificate" => match &f.cert {
            Some(c) => jobj! {
                "subject" => J::s(&c.subject),
                "issuer" => J::s(&c.issuer),
                "not_before" => J::s(&c.not_before),
                "not_after" => J::s(&c.not_after),
                "signature_algorithm" => J::s(&c.signature_algorithm),
                "curve" => J::s(&c.curve),
            },
            None => J::Null,
        },
    }
}

fn write_json(
    out: &Path,
    findings: &[Finding],
    files: u64,
    scope: &str,
    mode: &str,
    agent_records: &Option<String>,
) {
    let doc = jobj! {
        "format" => J::s("veloce-qsearch-findings/1"),
        "tool" => J::s("qSearch"),
        "tool_version" => J::s(VERSION),
        "vendor" => J::s("Lightrider Inc"),
        "scan_root" => J::s(scope),
        "mode" => J::s(mode),
        "generated_unix" => J::Num(now() as f64),
        "files_scanned" => J::Num(files as f64),
        "findings" => J::Arr(findings.iter().map(finding_json).collect()),
        "agent_runtime_records_merged" =>
            J::Bool(agent_records.is_some()),
    };
    let mut text = doc.pretty();
    if let Some(records) = agent_records {
        // Merge the agent self-report verbatim (spec 4.4: SDK runtime
        // validation records merge into the same store).
        let end = text.trim_end().to_string();
        let mut base = end;
        base.pop(); // trailing '}'
        base.push_str(",\n  \"agent_runtime_records\": ");
        base.push_str(records.trim());
        base.push_str("\n}\n");
        text = base;
    }
    fs::write(out.join("findings.json"), text).expect("write findings.json");
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn write_csv(out: &Path, findings: &[Finding]) {
    let mut w = String::from(
        "asset,algorithm,cryptographic_service,classification,risk,\
         source_of_evidence,provenance,confidence,last_observed_unix,\
         key_length_bits,discovery_type\n",
    );
    for f in findings {
        w.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{}\n",
            csv_escape(&f.asset),
            csv_escape(&f.algorithm),
            csv_escape(&f.service),
            f.classification,
            f.risk,
            csv_escape(&f.evidence),
            f.provenance,
            f.confidence,
            f.last_observed,
            match inventory::key_bits(f) {
                0 => String::new(),
                bits => bits.to_string(),
            },
            inventory::discovery_type(f)
        ));
    }
    fs::write(out.join("findings.csv"), w).expect("write findings.csv");
}

fn write_summary(
    out: &Path,
    findings: &[Finding],
    files: u64,
    scope: &str,
    eval: &evaluation::Evaluation,
) {
    let qv = findings
        .iter()
        .filter(|f| f.classification == "quantum-vulnerable")
        .count();
    let ready = findings
        .iter()
        .filter(|f| f.classification == "pqc-ready")
        .count();
    let high = findings.iter().filter(|f| f.risk == "high").count();
    let mut top: BTreeMap<&str, usize> = BTreeMap::new();
    for f in findings
        .iter()
        .filter(|f| f.classification == "quantum-vulnerable")
    {
        *top.entry(f.algorithm.as_str()).or_default() += 1;
    }
    let mut summary = String::new();
    summary.push_str("Veloce qSearch executive summary\n");
    summary.push_str("Lightrider Inc | Veloce PQC SDK\n\n");
    summary.push_str(&format!("Scan root: {}\n", scope));
    summary.push_str(&format!("Files scanned: {}\n", files));
    summary.push_str(&format!("Total findings: {}\n", findings.len()));
    summary.push_str(&format!("Quantum-vulnerable findings: {}\n", qv));
    summary.push_str(&format!("High-risk findings: {}\n", high));
    summary.push_str(&format!("PQC-ready findings: {}\n", ready));
    summary.push_str(&format!(
        "PQC readiness: {}\n",
        match eval.readiness_percent {
            Some(p) => format!("{}% of classified findings are PQC-ready", p),
            None => "not applicable (no classified findings)".to_string(),
        }
    ));
    summary.push_str(&format!(
        "Migration priority: P1 {} | P2 {} | P3 {} (rule set {})\n",
        eval.p1,
        eval.p2,
        eval.p3,
        evaluation::RULE_VERSION
    ));
    summary.push_str(&format!("Blind spots reported: {}\n\n", eval.blind_spots.len()));
    summary.push_str("Quantum-vulnerable algorithms by count:\n");
    let mut entries: Vec<(usize, &str)> = top.into_iter().map(|(k, v)| (v, k)).collect();
    entries.sort_by(|a, b| b.0.cmp(&a.0));
    for (count, alg) in entries.iter().take(10) {
        summary.push_str(&format!("  {:5}  {}\n", count, alg));
    }
    summary.push_str(
        "\nOutputs: findings.json (canonical), findings.csv, cbom.cdx.json \
         (CycloneDX 1.6), m2302-inventory.json and m2302-inventory.csv \
         (OMB M-23-02 Section II items), evaluation.json, \
         workbook-discovery-findings.csv and workbook-scanning-log.csv \
         (Light_Rider_CBOM_Template_Updated.xlsx sheets), \
         executive-summary.txt; runtime detail in qsearch-run.log\n",
    );
    fs::write(out.join("executive-summary.txt"), &summary).expect("write executive-summary.txt");
}
