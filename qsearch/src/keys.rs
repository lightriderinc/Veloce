// Key and certificate collector (spec 4.1): PEM certificates, private and
// public keys (PKCS#8, PKCS#1, SEC1, DSA, SPKI) and OpenSSH keys, identified
// by parsing their structure rather than by pattern. Reports algorithm,
// curve and key size. Key material itself is never copied into a finding.
//
// Input is untrusted: every length read from it is checked against the bytes
// present, and parsing returns None instead of panicking.

use crate::sha256;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Certificate,
    PrivateKey,
    PublicKey,
}

pub struct KeyFinding {
    /// 1-based line where the key or certificate starts.
    pub line: usize,
    /// For example "RSA-3072", "ECDSA/ECDH P-384", "Ed25519" or "ML-DSA-65".
    pub algorithm: String,
    pub kind: Kind,
    /// SHA-256 of the DER certificate, hex; certificates only.
    pub fingerprint: Option<String>,
    /// Format, for the finding's detail text.
    pub format: &'static str,
}

pub fn is_post_quantum(algorithm: &str) -> bool {
    algorithm.starts_with("ML-") || algorithm.starts_with("SLH-")
}

/// Every key and certificate in a text file.
pub fn collect(text: &str) -> Vec<KeyFinding> {
    let mut out = Vec::new();
    if text.contains("-----BEGIN ") {
        pem_blocks(text, &mut out);
    }
    if SSH_TYPES.iter().any(|(t, _)| text.contains(t)) {
        ssh_public_lines(text, &mut out);
    }
    out
}

// ---------- base64 ----------

pub fn b64_decode(input: &str) -> Option<Vec<u8>> {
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
        if matches!(c, b'=' | b'\n' | b'\r' | b' ' | b'\t') {
            continue;
        }
        buf = ((buf << 6) | u32::from(val(c)?)) & 0x00ff_ffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

// ---------- DER ----------

type Node = (u8, usize, usize); // tag, content start, content end

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;

fn tlv(b: &[u8], pos: usize) -> Option<Node> {
    let tag = *b.get(pos)?;
    if tag & 0x1f == 0x1f {
        return None; // multi-byte tags are not used by these formats
    }
    let first = *b.get(pos + 1)? as usize;
    let (len, header) = if first < 0x80 {
        (first, 2)
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = len.checked_mul(256)?.checked_add(*b.get(pos + 2 + i)? as usize)?;
        }
        (len, 2 + n)
    };
    let start = pos.checked_add(header)?;
    let end = start.checked_add(len)?;
    if end > b.len() {
        return None;
    }
    Some((tag, start, end))
}

/// The elements inside a constructed node, which must fill it exactly.
fn children(b: &[u8], node: Node, tag: u8) -> Option<Vec<Node>> {
    if node.0 != tag {
        return None;
    }
    let inner = &b[..node.2];
    let mut out = Vec::new();
    let mut pos = node.1;
    while pos < node.2 {
        let child = tlv(inner, pos)?;
        pos = child.2;
        out.push(child);
    }
    Some(out)
}

fn root(b: &[u8]) -> Option<Node> {
    let node = tlv(b, 0)?;
    if node.2 == b.len() { Some(node) } else { None }
}

fn content(b: &[u8], node: Node, tag: u8) -> Option<&[u8]> {
    if node.0 == tag { Some(&b[node.1..node.2]) } else { None }
}

/// Size of an unsigned big-endian number, in bits.
fn bit_length(n: &[u8]) -> usize {
    match n.iter().position(|&x| x != 0) {
        Some(i) => (n.len() - i - 1) * 8 + (8 - n[i].leading_zeros() as usize),
        None => 0,
    }
}

const NIST_SIG: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];
const NIST_KEM: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04];

#[derive(Clone, Copy, PartialEq)]
enum Alg {
    Rsa,
    Ec,
    Dsa,
    Named(&'static str),
}

fn algorithm(oid: &[u8]) -> Option<Alg> {
    Some(match oid {
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01] => Alg::Rsa,
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a] => Alg::Rsa, // RSASSA-PSS
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01] => Alg::Ec,
        [0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01] => Alg::Dsa,
        [0x2b, 0x65, 0x6e] => Alg::Named("X25519"),
        [0x2b, 0x65, 0x6f] => Alg::Named("X448"),
        [0x2b, 0x65, 0x70] => Alg::Named("Ed25519"),
        [0x2b, 0x65, 0x71] => Alg::Named("Ed448"),
        _ if oid.len() == 9 && oid.starts_with(NIST_SIG) => match oid[8] {
            0x11 => Alg::Named("ML-DSA-44"),
            0x12 => Alg::Named("ML-DSA-65"),
            0x13 => Alg::Named("ML-DSA-87"),
            0x14..=0x1f => Alg::Named("SLH-DSA"),
            _ => return None,
        },
        _ if oid.len() == 9 && oid.starts_with(NIST_KEM) => match oid[8] {
            0x01 => Alg::Named("ML-KEM-512"),
            0x02 => Alg::Named("ML-KEM-768"),
            0x03 => Alg::Named("ML-KEM-1024"),
            _ => return None,
        },
        _ => return None,
    })
}

fn curve(oid: &[u8]) -> Option<&'static str> {
    Some(match oid {
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07] => "P-256",
        [0x2b, 0x81, 0x04, 0x00, 0x22] => "P-384",
        [0x2b, 0x81, 0x04, 0x00, 0x23] => "P-521",
        [0x2b, 0x81, 0x04, 0x00, 0x0a] => "secp256k1",
        _ => return None,
    })
}

fn rsa_name(bits: Option<usize>) -> String {
    match bits {
        Some(n) if n > 0 => format!("RSA-{}", n),
        _ => "RSA".to_string(),
    }
}

fn ec_name(curve: Option<&str>) -> String {
    match curve {
        Some(c) => format!("ECDSA/ECDH {}", c),
        None => "EC (ECDSA/ECDH)".to_string(),
    }
}

fn dsa_name(bits: Option<usize>) -> String {
    match bits {
        Some(n) if n > 0 => format!("DSA-{}", n),
        _ => "DSA".to_string(),
    }
}

/// AlgorithmIdentifier: the algorithm and, for EC and DSA, what its
/// parameters say (curve name or prime size).
fn algorithm_id(b: &[u8], node: Node) -> Option<(Alg, Option<&'static str>, Option<usize>)> {
    let parts = children(b, node, SEQUENCE)?;
    let alg = algorithm(content(b, *parts.first()?, OID)?)?;
    let params = parts.get(1).copied();
    let curve_name = match (alg, params) {
        (Alg::Ec, Some(p)) => content(b, p, OID).and_then(curve),
        _ => None,
    };
    let dsa_bits = match (alg, params) {
        (Alg::Dsa, Some(p)) => children(b, p, SEQUENCE)
            .and_then(|v| v.first().copied())
            .and_then(|n| content(b, n, INTEGER))
            .map(bit_length),
        _ => None,
    };
    Some((alg, curve_name, dsa_bits))
}

/// SubjectPublicKeyInfo, as in certificates and "PUBLIC KEY" blocks.
fn spki(b: &[u8], node: Node) -> Option<String> {
    let parts = children(b, node, SEQUENCE)?;
    let (alg, curve_name, dsa_bits) = algorithm_id(b, *parts.first()?)?;
    Some(match alg {
        Alg::Rsa => {
            // BIT STRING: one unused-bits byte, then SEQUENCE { modulus, exponent }.
            let key = *parts.get(1)?;
            let inner = content(b, key, BIT_STRING)?.get(1..)?;
            rsa_name(rsa_public(inner))
        }
        Alg::Ec => ec_name(curve_name),
        Alg::Dsa => dsa_name(dsa_bits),
        Alg::Named(n) => n.to_string(),
    })
}

/// PKCS#1 RSAPublicKey: SEQUENCE { modulus, publicExponent }.
fn rsa_public(der: &[u8]) -> Option<usize> {
    let parts = children(der, root(der)?, SEQUENCE)?;
    Some(bit_length(content(der, *parts.first()?, INTEGER)?))
}

/// PKCS#1 RSAPrivateKey: SEQUENCE { version, modulus, ... }.
fn rsa_private(der: &[u8]) -> Option<usize> {
    let parts = children(der, root(der)?, SEQUENCE)?;
    Some(bit_length(content(der, *parts.get(1)?, INTEGER)?))
}

/// SEC1 ECPrivateKey: SEQUENCE { version, key, [0] curve, [1] public key }.
fn ec_private_curve(der: &[u8]) -> Option<&'static str> {
    let parts = children(der, root(der)?, SEQUENCE)?;
    let params = parts.iter().find(|n| n.0 == 0xa0)?;
    let oid = tlv(&der[..params.2], params.1)?;
    curve(content(der, oid, OID)?)
}

/// PKCS#8 PrivateKeyInfo: SEQUENCE { version, AlgorithmIdentifier, OCTET STRING key }.
fn pkcs8(der: &[u8]) -> Option<String> {
    let parts = children(der, root(der)?, SEQUENCE)?;
    let (alg, curve_name, dsa_bits) = algorithm_id(der, *parts.get(1)?)?;
    let key = content(der, *parts.get(2)?, OCTET_STRING)?;
    Some(match alg {
        Alg::Rsa => rsa_name(rsa_private(key)),
        Alg::Ec => ec_name(curve_name.or_else(|| ec_private_curve(key))),
        Alg::Dsa => dsa_name(dsa_bits),
        Alg::Named(n) => n.to_string(),
    })
}

/// "DSA PRIVATE KEY": SEQUENCE { version, p, q, g, y, x }.
fn dsa_private(der: &[u8]) -> Option<String> {
    let parts = children(der, root(der)?, SEQUENCE)?;
    Some(dsa_name(Some(bit_length(content(der, *parts.get(1)?, INTEGER)?))))
}

/// X.509 certificate: the key in tbsCertificate's SubjectPublicKeyInfo.
pub fn certificate(der: &[u8]) -> Option<String> {
    let cert = children(der, root(der)?, SEQUENCE)?;
    let tbs = children(der, *cert.first()?, SEQUENCE)?;
    // Fields: [0] version (optional), serial, signature, issuer, validity, subject, spki.
    let first = if tbs.first()?.0 == 0xa0 { 1 } else { 0 };
    spki(der, *tbs.get(first + 5)?)
}

/// Fallback for certificates the structured parser cannot read: look for a
/// known public key algorithm identifier anywhere in the DER.
fn certificate_by_oid(der: &[u8]) -> Option<String> {
    const OIDS: &[(&[u8], &str)] = &[
        (&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01], "RSA"),
        (&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01], "EC (ECDSA/ECDH)"),
        (&[0x06, 0x03, 0x2b, 0x65, 0x70], "Ed25519"),
        (&[0x06, 0x03, 0x2b, 0x65, 0x6e], "X25519"),
    ];
    let names: Vec<&str> = OIDS
        .iter()
        .filter(|(oid, _)| der.windows(oid.len()).any(|w| w == *oid))
        .map(|(_, n)| *n)
        .collect();
    if names.is_empty() { None } else { Some(names.join(" + ")) }
}

// ---------- OpenSSH ----------

const SSH_TYPES: &[(&str, &str)] = &[
    ("ssh-rsa", "RSA"),
    ("ssh-dss", "DSA"),
    ("ssh-ed25519", "Ed25519"),
    ("ssh-ed448", "Ed448"),
    ("ecdsa-sha2-nistp256", "ECDSA/ECDH P-256"),
    ("ecdsa-sha2-nistp384", "ECDSA/ECDH P-384"),
    ("ecdsa-sha2-nistp521", "ECDSA/ECDH P-521"),
    ("sk-ssh-ed25519@openssh.com", "Ed25519"),
    ("sk-ecdsa-sha2-nistp256@openssh.com", "ECDSA/ECDH P-256"),
];

/// Reads SSH wire-format fields: uint32 length, then that many bytes.
struct SshReader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> SshReader<'a> {
    fn u32(&mut self) -> Option<usize> {
        let bytes = self.b.get(self.pos..self.pos.checked_add(4)?)?;
        self.pos += 4;
        Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize)
    }
    fn string(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()?;
        let end = self.pos.checked_add(len)?;
        let s = self.b.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }
}

/// An SSH public key blob: its type, and the RSA or DSA size.
fn ssh_blob(blob: &[u8]) -> Option<String> {
    let mut r = SshReader { b: blob, pos: 0 };
    let kind = std::str::from_utf8(r.string()?).ok()?;
    let name = SSH_TYPES.iter().find(|(t, _)| *t == kind)?.1;
    Some(match name {
        "RSA" => {
            let _exponent = r.string()?;
            rsa_name(Some(bit_length(r.string()?)))
        }
        "DSA" => dsa_name(Some(bit_length(r.string()?))),
        n => n.to_string(),
    })
}

/// "OPENSSH PRIVATE KEY": the algorithm comes from the public key stored in
/// the clear before the (possibly encrypted) private part.
fn openssh_private(der: &[u8]) -> Option<String> {
    const MAGIC: &[u8] = b"openssh-key-v1\0";
    let rest = der.strip_prefix(MAGIC)?;
    let mut r = SshReader { b: rest, pos: 0 };
    r.string()?; // cipher
    r.string()?; // kdf
    r.string()?; // kdf options
    if r.u32()? == 0 {
        return None;
    }
    ssh_blob(r.string()?)
}

/// Lines such as "ssh-ed25519 AAAA... comment" in .pub, authorized_keys and
/// known_hosts files. The type must match the type inside the key data.
fn ssh_public_lines(text: &str, out: &mut Vec<KeyFinding>) {
    for (i, line) in text.lines().enumerate() {
        let words: Vec<&str> = line.split_whitespace().collect();
        for (w, word) in words.iter().enumerate() {
            if !SSH_TYPES.iter().any(|(t, _)| t == word) {
                continue;
            }
            let blob = match words.get(w + 1).and_then(|d| b64_decode(d)) {
                Some(b) => b,
                None => continue,
            };
            let mut r = SshReader { b: &blob, pos: 0 };
            if r.string() != Some(word.as_bytes()) {
                continue;
            }
            if let Some(algorithm) = ssh_blob(&blob) {
                out.push(KeyFinding {
                    line: i + 1,
                    algorithm,
                    kind: Kind::PublicKey,
                    fingerprint: None,
                    format: "OpenSSH public key",
                });
                break;
            }
        }
    }
}

// ---------- PEM ----------

fn pem_blocks(text: &str, out: &mut Vec<KeyFinding>) {
    let mut search = 0;
    while let Some(found) = text[search..].find("-----BEGIN ") {
        let begin = search + found;
        let label_start = begin + "-----BEGIN ".len();
        let label_end = match text[label_start..].find("-----") {
            Some(e) => label_start + e,
            None => return,
        };
        let label = &text[label_start..label_end];
        let body_start = label_end + 5;
        let end_marker = format!("-----END {}-----", label);
        let body_end = match text[body_start..].find(&end_marker) {
            Some(e) => body_start + e,
            None => {
                search = body_start;
                continue;
            }
        };
        search = body_end + end_marker.len();
        let body = &text[body_start..body_end];
        let line = text[..begin].matches('\n').count() + 1;
        if let Some(found) = pem_block(label, body, line) {
            out.push(found);
        }
    }
}

fn pem_block(label: &str, body: &str, line: usize) -> Option<KeyFinding> {
    let make = |algorithm: String, kind: Kind, format: &'static str| KeyFinding {
        line,
        algorithm,
        kind,
        fingerprint: None,
        format,
    };
    // Traditional encrypted keys carry headers and cannot be decoded, but
    // their label still names the algorithm.
    if body.contains("Proc-Type:") {
        let algorithm = match label {
            "RSA PRIVATE KEY" => "RSA",
            "EC PRIVATE KEY" => "EC (ECDSA/ECDH)",
            "DSA PRIVATE KEY" => "DSA",
            _ => return None,
        };
        return Some(make(algorithm.to_string(), Kind::PrivateKey, "encrypted PEM private key"));
    }
    let der = b64_decode(body)?;
    Some(match label {
        "CERTIFICATE" => {
            let algorithm = certificate(&der)
                .or_else(|| certificate_by_oid(&der))
                .unwrap_or_else(|| "X.509 certificate (unrecognized key type)".to_string());
            let mut sha = sha256::Sha256::new();
            sha.update(&der);
            KeyFinding {
                fingerprint: Some(sha256::hex(&sha.finalize())),
                ..make(algorithm, Kind::Certificate, "PEM certificate")
            }
        }
        "PRIVATE KEY" => make(pkcs8(&der)?, Kind::PrivateKey, "PKCS#8 private key"),
        "ENCRYPTED PRIVATE KEY" => make(
            "Private key (encrypted, algorithm not readable)".to_string(),
            Kind::PrivateKey,
            "encrypted PKCS#8 private key",
        ),
        "RSA PRIVATE KEY" => make(rsa_name(rsa_private(&der)), Kind::PrivateKey, "PKCS#1 RSA private key"),
        "EC PRIVATE KEY" => make(ec_name(ec_private_curve(&der)), Kind::PrivateKey, "SEC1 EC private key"),
        "DSA PRIVATE KEY" => make(dsa_private(&der)?, Kind::PrivateKey, "DSA private key"),
        "OPENSSH PRIVATE KEY" => make(openssh_private(&der)?, Kind::PrivateKey, "OpenSSH private key"),
        "PUBLIC KEY" => make(spki(&der, root(&der)?)?, Kind::PublicKey, "SPKI public key"),
        "RSA PUBLIC KEY" => make(rsa_name(rsa_public(&der)), Kind::PublicKey, "PKCS#1 RSA public key"),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_length_ignores_leading_zeros() {
        assert_eq!(bit_length(&[0x00, 0x80, 0x00]), 16);
        assert_eq!(bit_length(&[0x01]), 1);
        assert_eq!(bit_length(&[0x00]), 0);
    }

    #[test]
    fn malformed_input_never_panics() {
        let samples: [&[u8]; 6] = [
            &[],
            &[0x30],
            &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
            &[0x30, 0x03, 0x02, 0x05, 0x00],
            &[0x1f, 0x00],
            b"openssh-key-v1\0\xff\xff\xff\xff",
        ];
        for s in samples {
            let _ = certificate(s);
            let _ = pkcs8(s);
            let _ = rsa_private(s);
            let _ = rsa_public(s);
            let _ = ec_private_curve(s);
            let _ = dsa_private(s);
            let _ = openssh_private(s);
            let _ = ssh_blob(s);
        }
    }

    #[test]
    fn ssh_line_type_must_match_key_data() {
        // "ssh-rsa" followed by an Ed25519 key blob is not reported.
        let blob = b64_decode("AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl").unwrap();
        assert_eq!(ssh_blob(&blob).as_deref(), Some("Ed25519"));
        let mut out = Vec::new();
        ssh_public_lines("ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl x", &mut out);
        assert!(out.is_empty());
    }
}
