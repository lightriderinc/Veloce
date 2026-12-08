// Minimal X.509 reader for the certificate collector. It extracts the fields
// the inventory and the CBOM report: subject, issuer, validity, the public
// key algorithm with its length, and the signature algorithm. Read-only and
// offline; a certificate it cannot read falls back to the OID search.

#[derive(Clone, Default)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: String, // RFC 3339, UTC
    pub not_after: String,
    pub key_algorithm: String, // qSearch label of the public key algorithm
    pub key_oid: String,
    pub key_bits: u32, // 0 when the length is not determined
    pub curve: String, // named curve, when the key is an EC key
    pub signature_algorithm: String, // CycloneDX registry pattern name
    pub signature_oid: String,
}

// One DER element: (tag, content, remaining bytes).
fn tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *data.first()?;
    let first = *data.get(1)? as usize;
    let (len, header) = if first < 0x80 {
        (first, 2)
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 || data.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for b in &data[2..2 + n] {
            len = (len << 8) | *b as usize;
        }
        (len, 2 + n)
    };
    let end = header.checked_add(len)?;
    if data.len() < end {
        return None;
    }
    Some((tag, &data[header..end], &data[end..]))
}

fn expect(data: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (t, content, rest) = tlv(data)?;
    if t == tag {
        Some((content, rest))
    } else {
        None
    }
}

pub fn oid_string(der: &[u8]) -> String {
    if der.is_empty() {
        return String::new();
    }
    let mut parts: Vec<u64> = vec![(der[0] / 40) as u64, (der[0] % 40) as u64];
    let mut value = 0u64;
    for b in &der[1..] {
        value = (value << 7) | (*b & 0x7f) as u64;
        if *b & 0x80 == 0 {
            parts.push(value);
            value = 0;
        }
    }
    parts
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

fn text(tag: u8, content: &[u8]) -> String {
    if tag == 0x1e {
        // BMPString: UTF-16, big endian.
        let units: Vec<u16> = content
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(content).to_string()
    }
}

fn attribute_name(oid: &str) -> &str {
    match oid {
        "2.5.4.3" => "CN",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.5" => "serialNumber",
        "1.2.840.113549.1.9.1" => "emailAddress",
        "0.9.2342.19200300.100.1.25" => "DC",
        other => other,
    }
}

// Distinguished name in RFC 4514 order (most specific attribute first).
fn name(mut rdns: &[u8]) -> String {
    let mut parts: Vec<String> = Vec::new();
    while let Some((set, rest)) = expect(rdns, 0x31) {
        rdns = rest;
        let mut attrs = set;
        while let Some((attr, more)) = expect(attrs, 0x30) {
            attrs = more;
            if let Some((oid, value)) = expect(attr, 0x06) {
                if let Some((tag, content, _)) = tlv(value) {
                    let oid = oid_string(oid);
                    let escaped = text(tag, content).replace('\\', "\\\\").replace(',', "\\,");
                    parts.push(format!("{}={}", attribute_name(&oid), escaped));
                }
            }
        }
    }
    parts.reverse();
    parts.join(", ")
}

fn time(tag: u8, content: &[u8]) -> String {
    let s = String::from_utf8_lossy(content);
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    let full = match (tag, digits.len()) {
        (0x17, 12) => {
            let century = if &digits[..2] < "50" { "20" } else { "19" };
            format!("{}{}", century, digits)
        }
        (0x18, 14) => digits,
        _ => return String::new(),
    };
    format!(
        "{}-{}-{}T{}:{}:{}Z",
        &full[0..4],
        &full[4..6],
        &full[6..8],
        &full[8..10],
        &full[10..12],
        &full[12..14]
    )
}

// Length in bits of a DER INTEGER, without the sign byte.
fn integer_bits(content: &[u8]) -> u32 {
    let trimmed: &[u8] = match content.iter().position(|b| *b != 0) {
        Some(i) => &content[i..],
        None => return 0,
    };
    (trimmed.len() as u32 - 1) * 8 + (8 - trimmed[0].leading_zeros())
}

// (curve name, key length in bits) for a named-curve OID.
pub fn curve(oid: &str) -> Option<(&'static str, u32)> {
    Some(match oid {
        "1.2.840.10045.3.1.7" => ("secp256r1", 256),
        "1.3.132.0.34" => ("secp384r1", 384),
        "1.3.132.0.35" => ("secp521r1", 521),
        "1.3.132.0.10" => ("secp256k1", 256),
        "1.3.132.0.33" => ("secp224r1", 224),
        "1.2.840.10045.3.1.1" => ("secp192r1", 192),
        "1.3.36.3.3.2.8.1.1.7" => ("brainpoolP256r1", 256),
        "1.3.36.3.3.2.8.1.1.11" => ("brainpoolP384r1", 384),
        "1.3.36.3.3.2.8.1.1.13" => ("brainpoolP512r1", 512),
        _ => return None,
    })
}

// (qSearch label, fixed key length) for a public key algorithm OID.
fn key_algorithm(oid: &str) -> (&'static str, u32) {
    match oid {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => ("RSA", 0),
        "1.2.840.10045.2.1" => ("EC (ECDSA/ECDH)", 0),
        "1.2.840.10040.4.1" => ("DSA", 0),
        "1.2.840.113549.1.3.1" | "1.2.840.10046.2.1" => ("DH", 0),
        "1.3.101.112" => ("Ed25519", 256),
        "1.3.101.113" => ("Ed448", 456),
        "1.3.101.110" => ("X25519", 256),
        "1.3.101.111" => ("X448", 448),
        "2.16.840.1.101.3.4.3.17" => ("ML-DSA-44", 0),
        "2.16.840.1.101.3.4.3.18" => ("ML-DSA-65", 0),
        "2.16.840.1.101.3.4.3.19" => ("ML-DSA-87", 0),
        "2.16.840.1.101.3.4.4.1" => ("ML-KEM-512", 0),
        "2.16.840.1.101.3.4.4.2" => ("ML-KEM-768", 0),
        "2.16.840.1.101.3.4.4.3" => ("ML-KEM-1024", 0),
        o if o.starts_with("2.16.840.1.101.3.4.3.")
            && matches!(o.rsplit('.').next().and_then(|n| n.parse::<u32>().ok()), Some(20..=31)) =>
        {
            ("SLH-DSA", 0)
        }
        _ => ("", 0),
    }
}

fn signature_algorithm(oid: &str) -> &'static str {
    match oid {
        "1.2.840.113549.1.1.4" => "RSA-PKCS1-1.5-MD5",
        "1.2.840.113549.1.1.5" => "RSA-PKCS1-1.5-SHA-1",
        "1.2.840.113549.1.1.14" => "RSA-PKCS1-1.5-SHA-224",
        "1.2.840.113549.1.1.11" => "RSA-PKCS1-1.5-SHA-256",
        "1.2.840.113549.1.1.12" => "RSA-PKCS1-1.5-SHA-384",
        "1.2.840.113549.1.1.13" => "RSA-PKCS1-1.5-SHA-512",
        "1.2.840.113549.1.1.10" => "RSA-PSS",
        "1.2.840.10045.4.1" => "ECDSA-SHA-1",
        "1.2.840.10045.4.3.1" => "ECDSA-SHA-224",
        "1.2.840.10045.4.3.2" => "ECDSA-SHA-256",
        "1.2.840.10045.4.3.3" => "ECDSA-SHA-384",
        "1.2.840.10045.4.3.4" => "ECDSA-SHA-512",
        "1.2.840.10040.4.3" => "DSA-SHA-1",
        "2.16.840.1.101.3.4.3.2" => "DSA-SHA-256",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        o if o.starts_with("2.16.840.1.101.3.4.3.")
            && matches!(o.rsplit('.').next().and_then(|n| n.parse::<u32>().ok()), Some(20..=31)) =>
        {
            "SLH-DSA"
        }
        _ => "",
    }
}

// AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL }
fn algorithm_identifier(content: &[u8]) -> Option<(String, &[u8])> {
    let (oid, params) = expect(content, 0x06)?;
    Some((oid_string(oid), params))
}

pub fn parse(der: &[u8]) -> Option<CertInfo> {
    let (cert, _) = expect(der, 0x30)?;
    let (tbs, after_tbs) = expect(cert, 0x30)?;
    let (outer_sig, _) = expect(after_tbs, 0x30)?;

    // version [0] EXPLICIT is optional (absent in v1 certificates).
    let mut rest = tbs;
    if let Some((0xa0, _, r)) = tlv(rest) {
        rest = r;
    }
    let (_serial, rest) = expect(rest, 0x02)?;
    let (_inner_sig, rest) = expect(rest, 0x30)?;
    let (issuer, rest) = expect(rest, 0x30)?;
    let (validity, rest) = expect(rest, 0x30)?;
    let (subject, rest) = expect(rest, 0x30)?;
    let (spki, _) = expect(rest, 0x30)?;

    let (nb_tag, nb, validity_rest) = tlv(validity)?;
    let (na_tag, na, _) = tlv(validity_rest)?;

    let (spki_alg, spki_rest) = expect(spki, 0x30)?;
    let (key_oid, key_params) = algorithm_identifier(spki_alg)?;
    let (key_bitstring, _) = expect(spki_rest, 0x03)?;
    let key_bytes = key_bitstring.get(1..).unwrap_or(&[]); // skip unused-bits byte

    let (label, fixed_bits) = key_algorithm(&key_oid);
    let mut info = CertInfo {
        subject: name(subject),
        issuer: name(issuer),
        not_before: time(nb_tag, nb),
        not_after: time(na_tag, na),
        key_algorithm: label.to_string(),
        key_oid: key_oid.clone(),
        key_bits: fixed_bits,
        ..Default::default()
    };
    match label {
        "RSA" => {
            // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
            if let Some((rsa, _)) = expect(key_bytes, 0x30) {
                if let Some((modulus, _)) = expect(rsa, 0x02) {
                    info.key_bits = integer_bits(modulus);
                }
            }
        }
        "EC (ECDSA/ECDH)" => {
            if let Some((curve_oid, _)) = expect(key_params, 0x06) {
                let dotted = oid_string(curve_oid);
                match curve(&dotted) {
                    Some((name, bits)) => {
                        info.curve = name.to_string();
                        info.key_bits = bits;
                    }
                    None => info.curve = dotted,
                }
            }
            if info.key_bits == 0 && key_bytes.len() > 1 {
                // Uncompressed point: 0x04 || X || Y.
                info.key_bits = ((key_bytes.len() as u32 - 1) / 2) * 8;
            }
        }
        "DSA" | "DH" => {
            // Parameters ::= SEQUENCE { p INTEGER, ... }
            if let Some((params, _)) = expect(key_params, 0x30) {
                if let Some((p, _)) = expect(params, 0x02) {
                    info.key_bits = integer_bits(p);
                }
            }
        }
        _ => {}
    }

    if let Some((sig_oid, _)) = algorithm_identifier(outer_sig) {
        info.signature_algorithm = signature_algorithm(&sig_oid).to_string();
        info.signature_oid = sig_oid;
    }
    Some(info)
}

// ----------------------------------------------------------- SSH public keys

fn ssh_string(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let len = u32::from_be_bytes(data.get(..4)?.try_into().ok()?) as usize;
    let end = 4usize.checked_add(len)?;
    Some((data.get(4..end)?, &data[end..]))
}

// Key length in bits of an OpenSSH public key (key type and decoded blob).
pub fn ssh_key_bits(key_type: &str, blob: &[u8]) -> u32 {
    match key_type {
        "ssh-ed25519" => return 256,
        "ecdsa-sha2-nistp256" => return 256,
        "ecdsa-sha2-nistp384" => return 384,
        "ecdsa-sha2-nistp521" => return 521,
        _ => {}
    }
    let fields = || -> Option<u32> {
        let (_, rest) = ssh_string(blob)?; // key type
        let (first, rest) = ssh_string(rest)?;
        match key_type {
            "ssh-rsa" => {
                let (modulus, _) = ssh_string(rest)?; // e, then n
                Some(integer_bits(modulus))
            }
            "ssh-dss" => Some(integer_bits(first)), // p
            _ => None,
        }
    };
    fields().unwrap_or(0)
}
