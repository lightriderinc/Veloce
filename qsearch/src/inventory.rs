// Cryptographic system inventory in the terms of OMB M-23-02 Section II, as
// the CISA "Strategy for Migrating to Automated Post-Quantum Cryptography
// Discovery and Inventory Tools" (2024-08-15) assigns them:
//
//   collected by an automated discovery and inventory tool
//     item 4  algorithm, service provided, length of the associated keys
//     item 5  software package: COTS, GOTS or other, and its vendor
//     item 6  operating system with major and minor version
//   collected by manual means (no automated tool can determine them)
//     item 1  FISMA system identifier       item 7  hosting
//     item 2  FIPS 199 categorization       item 8  data lifecycle
//     item 3  HVA identifier                item 9  notes
//
// qSearch fills items 4, 5 and 6 from what it observes. Items 1, 2, 3, 7, 8
// and 9 come from an optional inventory profile; without one they are empty
// columns for manual entry. Nothing here is transmitted.
use crate::cbom::iso_timestamp;
use crate::hostinfo::HostInfo;
use crate::jobj;
use crate::json::{self, J};
use crate::Finding;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const SERVICE_KEYS: &str = "creation and exchange of encryption keys";
pub const SERVICE_CONNECTIONS: &str = "encrypted connections";
pub const SERVICE_SIGNATURES: &str = "creation and validation of digital signatures";

// The manually collected items, read from a JSON file the client maintains.
#[derive(Default)]
pub struct Profile {
    pub loaded: bool,
    pub fisma_system_id: String,
    pub fips199_categorization: String,
    pub hva_identifier: String,
    pub hosting: String,
    pub data_lifecycle: String,
    pub notes: String,
    pub software_package_type: String,
    pub software_package_vendor: String,
}

impl Profile {
    pub fn load(path: Option<&Path>) -> Profile {
        let doc = match path
            .and_then(|p| fs::read_to_string(p).ok())
            .and_then(|text| json::parse(&text))
        {
            Some(doc) => doc,
            None => return Profile::default(),
        };
        Profile {
            loaded: true,
            fisma_system_id: doc.text("fisma_system_id"),
            fips199_categorization: doc.text("fips199_categorization"),
            hva_identifier: doc.text("hva_identifier"),
            hosting: doc.text("hosting"),
            data_lifecycle: doc.text("data_lifecycle"),
            notes: doc.text("notes"),
            software_package_type: doc.text("software_package_type"),
            software_package_vendor: doc.text("software_package_vendor"),
        }
    }
}

// Key length of a finding in bits: the observed length, otherwise the length
// the algorithm name fixes. 0 when neither is known.
pub fn key_bits(f: &Finding) -> u32 {
    if f.key_bits > 0 {
        return f.key_bits;
    }
    let a = f.algorithm.to_lowercase();
    for (needle, bits) in [
        ("rsa-2048", 2048),
        ("rsa-3072", 3072),
        ("rsa-4096", 4096),
        ("p-256", 256),
        ("p256", 256),
        ("p-384", 384),
        ("p384", 384),
        ("p-521", 521),
        ("x25519", 256),
        ("curve25519", 256),
        ("ed25519", 256),
    ] {
        if a.contains(needle) {
            return bits;
        }
    }
    0
}

// Discovery type in the terms of the CISA strategy ("network, file system,
// database system, or software package").
pub fn discovery_type(f: &Finding) -> &'static str {
    let a = f.algorithm.as_str();
    let s = f.service.as_str();
    if f.collector == "host"
        && (a.starts_with("library:")
            || a.starts_with("tool:")
            || a.starts_with("process crypto usage")
            || a.starts_with("kernel")
            || s == "crypto library provider"
            || s == "operating environment")
    {
        "software package"
    } else {
        "file system"
    }
}

// Algorithms of OMB M-23-02 Appendix B: the public-key algorithms a
// cryptanalytically relevant quantum computer breaks.
pub fn appendix_b(f: &Finding) -> bool {
    let a = f.algorithm.to_lowercase();
    let legacy = ["3des", "des3", "rc4", "arc4", "md5", "md4"];
    !(legacy.iter().any(|l| a.contains(l)) || a.ends_with(": des"))
}

// Service provided, in the three services M-23-02 names.
pub fn services(f: &Finding) -> Vec<&'static str> {
    let s = f.service.to_lowercase();
    let a = f.algorithm.to_lowercase();
    let mut out: Vec<&'static str> = Vec::new();
    let mut add = |v: &'static str| {
        if !out.contains(&v) {
            out.push(v);
        }
    };
    if s.contains("key establishment") {
        add(SERVICE_KEYS);
    }
    if s.contains("encrypted connection") {
        add(SERVICE_CONNECTIONS);
    }
    if s.contains("signature") || s.contains("authentication") {
        add(SERVICE_SIGNATURES);
    }
    if s.contains("key material") {
        add(SERVICE_KEYS);
        add(SERVICE_SIGNATURES);
    }
    if s == "kernel crypto api" {
        if a.contains("ecdh") || a.contains("curve25519") || a.ends_with(": dh") || a.contains("ffdhe") {
            add(SERVICE_KEYS);
        } else if a.contains("dsa") || a.contains("ed25519") {
            add(SERVICE_SIGNATURES);
        } else if a.contains("rsa") || a.contains("pkcs1") {
            add(SERVICE_KEYS);
            add(SERVICE_SIGNATURES);
        }
    }
    out
}

// Software package a finding belongs to: (name, type, vendor or developer).
// The type is one of the three M-23-02 choices or "not determined".
pub fn software_package(f: &Finding, host: &HostInfo, profile: &Profile) -> (String, String, String) {
    const COTS: &str = "Commercial-Off-the-Shelf";
    const OTHER_OPEN: &str = "Other (open source)";
    let a = f.algorithm.as_str();
    let product = a
        .strip_prefix("library: ")
        .map(|rest| rest.rsplit_once(" (").map(|(p, _)| p).unwrap_or(rest))
        .or_else(|| a.strip_prefix("tool: "));
    if let Some(product) = product {
        let p = product.to_lowercase();
        let (kind, vendor) = if p.contains("windows") {
            (COTS, "Microsoft")
        } else if p.contains("apple") {
            (COTS, "Apple")
        } else if p.contains("openssl") {
            (OTHER_OPEN, "OpenSSL Project")
        } else if p.contains("gnutls") {
            (OTHER_OPEN, "GnuTLS project")
        } else if p.contains("libgcrypt") {
            (OTHER_OPEN, "GnuPG project")
        } else if p.contains("nss") {
            (OTHER_OPEN, "Mozilla")
        } else if p.contains("nettle") {
            (OTHER_OPEN, "Nettle project")
        } else if p.contains("libsodium") {
            (OTHER_OPEN, "libsodium project")
        } else if p.contains("mbed") {
            (OTHER_OPEN, "Trusted Firmware")
        } else if p.contains("wolfssl") {
            (COTS, "wolfSSL Inc")
        } else if p.contains("kerberos") {
            (OTHER_OPEN, "MIT")
        } else if p.contains("libssh") {
            (OTHER_OPEN, "libssh project")
        } else if p.contains("cryptsetup") {
            (OTHER_OPEN, "cryptsetup project")
        } else {
            ("not determined", "")
        };
        return (product.to_string(), kind.to_string(), vendor.to_string());
    }
    if a.starts_with("kernel") {
        return ("Linux kernel".to_string(), OTHER_OPEN.to_string(), "Linux kernel community".to_string());
    }
    if a.starts_with("SSH host key") || a.starts_with("sshd policy") {
        return ("OpenSSH server".to_string(), OTHER_OPEN.to_string(), "OpenBSD project".to_string());
    }
    if f.asset.starts_with("Windows certificate store") {
        return (host.os_name.clone(), COTS.to_string(), "Microsoft".to_string());
    }
    // Source, configuration and certificate files of the scanned party: the
    // tool cannot tell who built the software. The profile may say so.
    (
        String::new(),
        if profile.software_package_type.is_empty() {
            "not determined".to_string()
        } else {
            profile.software_package_type.clone()
        },
        profile.software_package_vendor.clone(),
    )
}

struct Entry<'a> {
    first: &'a Finding,
    occurrences: usize,
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

const CSV_HEADERS: &[&str] = &[
    "Item 1: FISMA system identifier",
    "Item 2: FIPS 199 categorization",
    "Item 3: HVA identifier",
    "Item 4: Algorithm",
    "Item 4: Service provided",
    "Item 4: Key length (bits)",
    "Item 5: Software package",
    "Item 5: Package type",
    "Item 5: Vendor or developer",
    "Item 6: Operating system",
    "Item 7: Hosting",
    "Item 8: Data lifecycle and time to live",
    "Item 9: Notes",
    "Asset",
    "Occurrences",
    "Evidence",
    "Discovery type",
    "M-23-02 Appendix B algorithm",
    "Migration priority",
    "Recommended replacement",
];

#[allow(clippy::too_many_arguments)]
pub fn write(
    out: &Path,
    findings: &[Finding],
    host: &HostInfo,
    profile: &Profile,
    scope: &str,
    mode: &str,
    version: &str,
    now: u64,
) {
    // One entry per cryptographic system: asset, algorithm, service, key
    // length. Repeated matches in one file are one entry with a count.
    let mut entries: BTreeMap<(String, String, String, u32), Entry> = BTreeMap::new();
    let mut order: Vec<(String, String, String, u32)> = Vec::new();
    for f in findings.iter().filter(|f| f.classification == "quantum-vulnerable") {
        let key = (f.asset.clone(), f.algorithm.clone(), f.service.clone(), key_bits(f));
        match entries.get_mut(&key) {
            Some(entry) => entry.occurrences += 1,
            None => {
                order.push(key.clone());
                entries.insert(key, Entry { first: f, occurrences: 1 });
            }
        }
    }

    let os = host.os_label();
    let manual = |value: &str| -> J {
        jobj! {
            "value" => J::s(value),
            "collection" => J::s(if value.is_empty() { "manual, not supplied" } else { "manual, from the inventory profile" }),
        }
    };
    let mut rows: Vec<J> = Vec::new();
    let mut csv = CSV_HEADERS
        .iter()
        .map(|h| csv_escape(h))
        .collect::<Vec<_>>()
        .join(",");
    csv.push('\n');
    let mut key_lengths_known = 0usize;
    for key in &order {
        let entry = &entries[key];
        let f = entry.first;
        let bits = key.3;
        if bits > 0 {
            key_lengths_known += 1;
        }
        let provided = services(f);
        let service_text = if provided.is_empty() {
            format!("not one of the three M-23-02 services ({})", f.service)
        } else {
            provided.join("; ")
        };
        let (package, package_type, vendor) = software_package(f, host, profile);
        let priority = crate::evaluation::priority(f);
        let target = crate::evaluation::target(f);
        let mut members = vec![
            ("information_system".to_string(), J::s(scope)),
            ("asset".to_string(), J::s(&f.asset)),
            ("cryptographic_algorithm".to_string(), J::s(&f.algorithm)),
            ("service_provided".to_string(), J::s(&service_text)),
            ("usage".to_string(), J::s(&f.service)),
            (
                "key_length_bits".to_string(),
                if bits > 0 { J::Num(bits as f64) } else { J::Null },
            ),
            ("software_package".to_string(), J::s(&package)),
            ("software_package_type".to_string(), J::s(&package_type)),
            ("software_package_vendor".to_string(), J::s(&vendor)),
            ("operating_system".to_string(), J::s(&os)),
            ("quantum_vulnerable".to_string(), J::Bool(true)),
            ("appendix_b_algorithm".to_string(), J::Bool(appendix_b(f))),
            ("occurrences".to_string(), J::Num(entry.occurrences as f64)),
            ("evidence".to_string(), J::s(&f.evidence)),
            ("discovery_type".to_string(), J::s(discovery_type(f))),
            ("provenance".to_string(), J::s(&f.provenance)),
            ("confidence".to_string(), J::s(&f.confidence)),
            ("migration_priority".to_string(), J::s(priority)),
            ("recommended_replacement".to_string(), J::s(target)),
        ];
        if let Some(c) = &f.cert {
            members.push((
                "certificate".to_string(),
                jobj! {
                    "subject" => J::s(&c.subject),
                    "issuer" => J::s(&c.issuer),
                    "not_after" => J::s(&c.not_after),
                    "signature_algorithm" => J::s(&c.signature_algorithm),
                },
            ));
        }
        rows.push(J::Obj(members));

        let bits_text = if bits > 0 { bits.to_string() } else { String::new() };
        let occurrences = entry.occurrences.to_string();
        let cells: [&str; 20] = [
            &profile.fisma_system_id,
            &profile.fips199_categorization,
            &profile.hva_identifier,
            &f.algorithm,
            &service_text,
            &bits_text,
            &package,
            &package_type,
            &vendor,
            &os,
            &profile.hosting,
            &profile.data_lifecycle,
            &profile.notes,
            &f.asset,
            &occurrences,
            &f.evidence,
            discovery_type(f),
            if appendix_b(f) { "yes" } else { "no" },
            priority,
            target,
        ];
        csv.push_str(&cells.iter().map(|c| csv_escape(c)).collect::<Vec<_>>().join(","));
        csv.push('\n');
    }

    let host_covered = mode != "scan";
    let coverage = J::Arr(vec![
        jobj! {
            "type" => J::s("file system"),
            "covered" => J::Bool(true),
            "detail" => J::s("source, configuration, certificate and key files in the scanned folders; certificate stores and SSH configuration of the computer"),
        },
        jobj! {
            "type" => J::s("software package"),
            "covered" => J::Bool(host_covered),
            "detail" => J::s(if host_covered {
                "installed cryptographic libraries and tools, kernel algorithms, and processes with a cryptographic library loaded; algorithms embedded in other software packages are not determined"
            } else {
                "not part of a folder scan; run `qsearch system` or `qsearch auto`"
            }),
        },
        jobj! {
            "type" => J::s("network"),
            "covered" => J::Bool(false),
            "detail" => J::s("qSearch does not observe network traffic or probe endpoints; use a network discovery tool or manual collection"),
        },
        jobj! {
            "type" => J::s("database system"),
            "covered" => J::Bool(false),
            "detail" => J::s("qSearch does not inspect database encryption settings; use manual collection"),
        },
    ]);

    let doc = jobj! {
        "format" => J::s("veloce-m2302-inventory/2"),
        "reference" => jobj! {
            "memorandum" => J::s("OMB M-23-02, Migrating to Post-Quantum Cryptography, Section II"),
            "strategy" => J::s("CISA, Strategy for Migrating to Automated Post-Quantum Cryptography Discovery and Inventory Tools, 2024-08-15"),
        },
        "tool" => jobj! {
            "name" => J::s("qSearch"),
            "version" => J::s(version),
            "vendor" => J::s("Lightrider Inc"),
            "role" => J::s("automated cryptography discovery and inventory (ACDI) tool"),
        },
        "generated_unix" => J::Num(now as f64),
        "generated" => J::s(&iso_timestamp(now)),
        "information_system" => jobj! {
            "name" => J::s(scope),
            "host" => J::s(&host.hostname),
            "item_1_fisma_system_identifier" => manual(&profile.fisma_system_id),
            "item_2_fips_199_categorization" => manual(&profile.fips199_categorization),
            "item_3_hva_identifier" => manual(&profile.hva_identifier),
            "item_6_operating_system" => jobj! {
                "value" => J::s(&os),
                "name" => J::s(&host.os_name),
                "version" => J::s(&host.os_version),
                "detail" => J::s(&host.os_detail),
                "architecture" => J::s(&host.arch),
                "collection" => J::s("automated"),
            },
            "item_7_hosting" => manual(&profile.hosting),
            "item_8_data_lifecycle" => manual(&profile.data_lifecycle),
            "item_9_notes" => manual(&profile.notes),
        },
        "inventory_profile_loaded" => J::Bool(profile.loaded),
        "automated_items" => J::Arr(vec![
            J::s("item 4: algorithm, service provided, key length"),
            J::s("item 5: software package, type, vendor (where the package is identified)"),
            J::s("item 6: operating system with version"),
        ]),
        "manual_items" => J::Arr(vec![
            J::s("item 1: FISMA system identifier"),
            J::s("item 2: FIPS 199 categorization"),
            J::s("item 3: HVA identifier"),
            J::s("item 7: hosting"),
            J::s("item 8: data lifecycle and time to live"),
            J::s("item 9: notes"),
        ]),
        "discovery_coverage" => coverage,
        "counts" => jobj! {
            "entries" => J::Num(rows.len() as f64),
            "key_length_determined" => J::Num(key_lengths_known as f64),
            "key_length_not_determined" => J::Num((rows.len() - key_lengths_known) as f64),
        },
        "entries" => J::Arr(rows),
    };
    fs::write(out.join("m2302-inventory.json"), doc.pretty()).expect("write m2302-inventory.json");
    fs::write(out.join("m2302-inventory.csv"), csv).expect("write m2302-inventory.csv");
}
