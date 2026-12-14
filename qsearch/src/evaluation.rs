// qSearch evaluation (spec 4.8): turns normalized findings into the
// per-asset CBOM view, the migration priority, the recommended replacement
// and the readiness indicator. Deterministic and offline; every value is
// derived from the findings of the same run.
use crate::jobj;
use crate::json::J;
use crate::Finding;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const RULE_VERSION: &str = "1";
const MAX_LOCATIONS: usize = 64;

pub struct Asset {
    pub name: String,
    pub asset_type: String, // algorithm | certificate | protocol | related-crypto-material | library | configuration
    pub classification: String,
    pub risk: String,
    pub priority: String,
    pub target: String,
    pub occurrences: usize,
    pub services: Vec<String>,
    pub collectors: Vec<String>,
    pub locations: Vec<String>,
}

pub struct Evaluation {
    pub assets: Vec<Asset>,
    pub blind_spots: Vec<(String, String)>, // (asset, limitation)
    pub total: usize,
    pub quantum_vulnerable: usize,
    pub pqc_ready: usize,
    pub quantum_safe: usize, // AES, SHA-2, HMAC...: listed, never counted as risk
    pub context: usize,
    pub mentions: usize, // names only in comments or documentation (part of context)
    pub high_risk: usize,
    pub p1: usize,
    pub p2: usize,
    pub p3: usize,
    pub readiness_percent: Option<u32>,
}

fn is_blind_spot(f: &Finding) -> bool {
    f.service == "coverage limitation"
}

fn confidentiality_service(service: &str) -> bool {
    let s = service.to_lowercase();
    s.contains("key establishment") || s.contains("encrypted connection") || s.contains("key material")
}

// Migration priority of one finding.
//   P1  quantum-vulnerable, high risk, protects confidentiality (key
//       establishment, encrypted connection, key material): recorded
//       traffic is exposed to later decryption.
//   P2  quantum-vulnerable, high risk, any other service (signatures,
//       authentication, registered kernel algorithms).
//   P3  quantum-vulnerable, medium risk: review.
pub fn priority(f: &Finding) -> &'static str {
    if f.classification != "quantum-vulnerable" {
        return "none";
    }
    if f.risk != "high" {
        return "P3";
    }
    // A signature-only key (Ed25519, DSA, ECDSA) at rest cannot decrypt
    // recorded traffic: authentication, P2.
    let key_material = f.service.to_lowercase().contains("key material");
    if confidentiality_service(&f.service) && !(key_material && signature_only(&f.algorithm.to_lowercase())) {
        "P1"
    } else {
        "P2"
    }
}

const TARGET_BOTH: &str = "ML-KEM-768 (key establishment) and ML-DSA-65 (signatures)";
const TARGET_KEM: &str = "ML-KEM-768 (TLS 1.3: X25519MLKEM768 hybrid)";
const TARGET_SIG: &str = "ML-DSA-65";

/// Algorithms that only sign (no key establishment).
fn signature_only(a: &str) -> bool {
    a.contains("ed25519") || a.contains("ed448") || (a.contains("dsa") && !a.contains("ecdh"))
}

/// Algorithms that only establish keys (no signatures).
fn key_establishment_only(a: &str) -> bool {
    a.contains("x25519") || a.contains("x448") || (a.contains("dh") && !a.contains("dsa"))
}

// Recommended replacement for one quantum-vulnerable finding.
pub fn target(f: &Finding) -> &'static str {
    if f.classification != "quantum-vulnerable" {
        return "";
    }
    let a = f.algorithm.to_lowercase();
    let s = f.service.to_lowercase();
    if a.contains("3des") || a.contains("rc4") {
        return "AES-256-GCM";
    }
    if a.contains("md5") {
        return "SHA-384";
    }
    // Other legacy ciphers and hashes, also as OS-registered names
    // ("Windows CNG algorithm: DESX", "kernel algorithm: des3_ede", "md4").
    let name = a.rsplit(": ").next().unwrap_or(&a);
    if ["des", "desx", "rc2", "arc4"].contains(&name) || name.starts_with("des3") || name.starts_with("des-") {
        return "AES-256-GCM";
    }
    if name == "md2" || name.starts_with("md4") || name == "sha-1" || name == "sha1" {
        return "SHA-384";                       // a hash is replaced by a hash
    }
    if s.contains("key material") {
        // A key file: replaced according to what its algorithm can do.
        return if signature_only(&a) {
            TARGET_SIG
        } else if key_establishment_only(&a) {
            TARGET_KEM
        } else {
            TARGET_BOTH
        };
    }
    let kem = s.contains("key establishment")
        || s.contains("encrypted connection")
        || a.contains("dh")
        || a.contains("x25519")
        || a.contains("curve25519");
    let sig = s.contains("signature")
        || s.contains("authentication")
        || a.contains("dsa")
        || a.contains("ed25519");
    match (kem, sig) {
        (true, false) => TARGET_KEM,
        (false, true) => TARGET_SIG,
        _ => TARGET_BOTH,
    }
}

fn asset_type(f: &Finding) -> &'static str {
    let a = f.algorithm.as_str();
    let s = f.service.as_str();
    if a.starts_with("library:")
        || a.starts_with("tool:")
        || a.starts_with("process crypto usage")
        || s == "crypto library provider"
        || s == "library usage"
        || s.starts_with("active cryptography")
    {
        "library"
    } else if s == "endpoint configuration" {
        "configuration"
    } else if a.starts_with("SSH host key") {
        "related-crypto-material"
    } else if a.starts_with("OS certificate store") || a.starts_with("X.509") {
        "certificate"
    } else if a.starts_with("TLS") {
        "protocol"
    } else {
        "algorithm"
    }
}

fn rank<'a>(order: &[&'a str], value: &str) -> usize {
    order.iter().position(|v| *v == value).unwrap_or(order.len())
}

const RISKS: &[&str] = &["high", "medium", "info"];
const CLASSES: &[&str] = &["quantum-vulnerable", "pqc-ready", "quantum-safe", "context"];
const PRIORITIES: &[&str] = &["P1", "P2", "P3", "none"];

fn push_unique(list: &mut Vec<String>, value: &str) {
    if !value.is_empty() && !list.iter().any(|v| v == value) {
        list.push(value.to_string());
    }
}

pub fn evaluate(findings: &[Finding]) -> Evaluation {
    let mut by_name: BTreeMap<&str, Asset> = BTreeMap::new();
    let mut eval = Evaluation {
        assets: Vec::new(),
        blind_spots: Vec::new(),
        total: findings.len(),
        quantum_vulnerable: 0,
        pqc_ready: 0,
        quantum_safe: 0,
        context: 0,
        mentions: 0,
        high_risk: 0,
        p1: 0,
        p2: 0,
        p3: 0,
        readiness_percent: None,
    };
    for f in findings {
        match f.classification.as_str() {
            "quantum-vulnerable" => eval.quantum_vulnerable += 1,
            "pqc-ready" => eval.pqc_ready += 1,
            "quantum-safe" => eval.quantum_safe += 1,
            _ => eval.context += 1,
        }
        if f.risk == "high" {
            eval.high_risk += 1;
        }
        let p = priority(f);
        match p {
            "P1" => eval.p1 += 1,
            "P2" => eval.p2 += 1,
            "P3" => eval.p3 += 1,
            _ => {}
        }
        if is_blind_spot(f) {
            eval.blind_spots.push((f.asset.clone(), f.algorithm.clone()));
            continue;
        }
        // A name only mentioned in a comment or documentation is counted
        // (as context) but is not a cryptographic asset.
        if f.provenance.starts_with("mentioned") {
            eval.mentions += 1;
            continue;
        }
        let asset = by_name.entry(f.algorithm.as_str()).or_insert_with(|| Asset {
            name: f.algorithm.clone(),
            asset_type: asset_type(f).to_string(),
            classification: f.classification.clone(),
            risk: f.risk.clone(),
            priority: p.to_string(),
            target: String::new(),
            occurrences: 0,
            services: Vec::new(),
            collectors: Vec::new(),
            locations: Vec::new(),
        });
        asset.occurrences += 1;
        if rank(CLASSES, &f.classification) < rank(CLASSES, &asset.classification) {
            asset.classification = f.classification.clone();
        }
        if rank(RISKS, &f.risk) < rank(RISKS, &asset.risk) {
            asset.risk = f.risk.clone();
        }
        if rank(PRIORITIES, p) < rank(PRIORITIES, &asset.priority) {
            asset.priority = p.to_string();
        }
        // The replacement follows the finding that set the priority; a
        // later finding only widens a single-purpose target to both.
        let t = target(f);
        if asset.target.is_empty() {
            asset.target = t.to_string();
        } else if !t.is_empty() && asset.target != t {
            asset.target = TARGET_BOTH.to_string();
        }
        push_unique(&mut asset.services, &f.service);
        push_unique(&mut asset.collectors, &f.collector);
        if asset.locations.len() < MAX_LOCATIONS {
            asset.locations.push(f.evidence.clone());
        }
    }
    let classified = eval.quantum_vulnerable + eval.pqc_ready;
    if classified > 0 {
        eval.readiness_percent =
            Some(((eval.pqc_ready as f64) * 100.0 / (classified as f64)).round() as u32);
    }
    let mut assets: Vec<Asset> = by_name.into_values().collect();
    assets.sort_by(|a, b| {
        rank(PRIORITIES, &a.priority)
            .cmp(&rank(PRIORITIES, &b.priority))
            .then(rank(RISKS, &a.risk).cmp(&rank(RISKS, &b.risk)))
            .then(b.occurrences.cmp(&a.occurrences))
            .then(a.name.cmp(&b.name))
    });
    eval.assets = assets;
    eval
}

fn strings(values: &[String]) -> J {
    J::Arr(values.iter().map(|v| J::s(v)).collect())
}

pub fn write(out: &Path, eval: &Evaluation, scope: &str, mode: &str, version: &str, now: u64) {
    let assets: Vec<J> = eval
        .assets
        .iter()
        .map(|a| {
            jobj! {
                "name" => J::s(&a.name),
                "asset_type" => J::s(&a.asset_type),
                "classification" => J::s(&a.classification),
                "risk" => J::s(&a.risk),
                "priority" => J::s(&a.priority),
                "target" => J::s(&a.target),
                "occurrences" => J::Num(a.occurrences as f64),
                "services" => strings(&a.services),
                "collectors" => strings(&a.collectors),
                "locations" => strings(&a.locations),
            }
        })
        .collect();
    let blind: Vec<J> = eval
        .blind_spots
        .iter()
        .map(|(asset, limitation)| {
            jobj! { "asset" => J::s(asset), "limitation" => J::s(limitation) }
        })
        .collect();
    let readiness = match eval.readiness_percent {
        Some(p) => J::Num(p as f64),
        None => J::s("not applicable"),
    };
    let doc = jobj! {
        "format" => J::s("veloce-qsearch-evaluation/1"),
        "rule_version" => J::s(RULE_VERSION),
        "tool" => J::s("qSearch"),
        "tool_version" => J::s(version),
        "mode" => J::s(mode),
        "scan_root" => J::s(scope),
        "generated_unix" => J::Num(now as f64),
        "counts" => jobj! {
            "total" => J::Num(eval.total as f64),
            "quantum_vulnerable" => J::Num(eval.quantum_vulnerable as f64),
            "pqc_ready" => J::Num(eval.pqc_ready as f64),
            "quantum_safe" => J::Num(eval.quantum_safe as f64),
            "context" => J::Num(eval.context as f64),
            "mentions" => J::Num(eval.mentions as f64),
            "high_risk" => J::Num(eval.high_risk as f64),
            "blind_spots" => J::Num(eval.blind_spots.len() as f64),
            "assets" => J::Num(eval.assets.len() as f64),
        },
        "priorities" => jobj! {
            "P1" => J::Num(eval.p1 as f64),
            "P2" => J::Num(eval.p2 as f64),
            "P3" => J::Num(eval.p3 as f64),
        },
        "readiness_percent" => readiness,
        "readiness_basis" => J::s(
            "PQC-ready findings divided by PQC-ready plus quantum-vulnerable \
             findings; bounded by the reported blind spots"),
        "assets" => J::Arr(assets),
        "blind_spots" => J::Arr(blind),
    };
    fs::write(out.join("evaluation.json"), doc.pretty()).expect("write evaluation.json");
}

#[cfg(test)]
mod target_tests {
    use super::*;

    fn vulnerable(algorithm: &str, service: &str) -> Finding {
        Finding {
            algorithm: algorithm.to_string(),
            service: service.to_string(),
            classification: "quantum-vulnerable".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn legacy_ciphers_and_hashes_get_symmetric_targets() {
        let os = "OS crypto API (Windows CNG)";
        for name in ["Windows CNG algorithm: DES", "Windows CNG algorithm: DESX", "Windows CNG algorithm: RC2",
                     "kernel algorithm: des3_ede", "Windows CNG algorithm: 3DES_112"] {
            assert_eq!(target(&vulnerable(name, os)), "AES-256-GCM", "{}", name);
        }
        for name in ["Windows CNG algorithm: MD2", "Windows CNG algorithm: MD4", "kernel algorithm: md4"] {
            assert_eq!(target(&vulnerable(name, os)), "SHA-384", "{}", name);
        }
        assert_eq!(target(&vulnerable("Windows CNG algorithm: DSA", os)), TARGET_SIG);
        assert_eq!(target(&vulnerable("RSA", "key establishment")), TARGET_KEM);
    }

    #[test]
    fn hashes_and_signature_keys_get_the_right_replacement() {
        let mut sha1 = vulnerable("SHA-1", "message digest");
        sha1.risk = "medium".to_string();
        assert_eq!(target(&sha1), "SHA-384");
        assert_eq!(priority(&sha1), "P3");
        let key = "key material at rest";
        let vulnerable = |a: &str, s: &str| Finding { risk: "high".to_string(), ..vulnerable(a, s) };
        let ed = vulnerable("Ed25519", key);
        assert_eq!((target(&ed), priority(&ed)), (TARGET_SIG, "P2"));
        let ecdsa = vulnerable("ECDSA", key);
        assert_eq!((target(&ecdsa), priority(&ecdsa)), (TARGET_SIG, "P2"));
        let x = vulnerable("X25519", key);
        assert_eq!((target(&x), priority(&x)), (TARGET_KEM, "P1"));
        let rsa = vulnerable("RSA-2048", key);
        assert_eq!((target(&rsa), priority(&rsa)), (TARGET_BOTH, "P1"));
        let ec = vulnerable("ECDSA/ECDH P-256", key);
        assert_eq!((target(&ec), priority(&ec)), (TARGET_BOTH, "P1"));
    }
}
