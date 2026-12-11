# CBOM interoperability (CycloneDX 1.6)

`cbom.cdx.json` is a CycloneDX 1.6 JSON document. It validates against the
official `bom-1.6.schema.json`; the test suite checks this on every run
(`tests/test_gate_g2_cbom.py`, schema copies in `tests/schemas/cyclonedx/`).
The agent export (`veloce cbom cyclonedx`, `export_cbom(format="cyclonedx")`)
follows the same rules.

## Rules the file follows

| Rule | Reason |
|---|---|
| `specVersion` is `1.6`, JSON, UTF-8 | SandboxAQ AQtive Guard documents CBOM import for CycloneDX 1.4 and 1.6 in JSON. cbomkit-theia reads and writes 1.6 |
| `serialNumber` (`urn:uuid:`, version 4) and `version: 1` are always present | Optional in the schema, required by the cbomkit viewer |
| Every component has `type`, `name`, and a unique `bom-ref` | The cbomkit compliance check requires `bom-ref` on every component |
| Every `cryptographic-asset` has `cryptoProperties.assetType` and the matching properties object | Schema and consumer expectation |
| Every algorithm has a `primitive` | AQtive Guard and cbomkit classify by primitive |
| `parameterSetIdentifier`, `curve`, and `oid` are set when known | A consumer can identify the algorithm without parsing `name` |
| Post-quantum algorithms carry `nistQuantumSecurityLevel` and names that contain `ML-KEM`, `ML-DSA`, or `SLH-DSA` | cbomkit rates these as quantum safe |
| Classical public-key algorithms carry `nistQuantumSecurityLevel: 0` | Marks them as not quantum safe |
| Evidence is `occurrences` with `location`, `line` for a source match, and the matched pattern in `additionalContext` | AQtive Guard reads the reference to the source code; cbomkit shows one row per occurrence |
| Source text is never copied into the file | The CBOM is meant to be shared |
| `dependencies` has one node per component; every reference names a component of the file | Schema guidance and the cbomkit dependency view |
| No field outside the 1.6 schema; Lightrider values are `properties` named `veloce:*` | Every schema object forbids additional properties |
| No CycloneDX 1.7 field (`algorithmFamily`, `ellipticCurve`, `relatedCryptographicAssets`) | 1.7 fields are invalid in a 1.6 file |

## Component model

| qSearch observation | Component |
|---|---|
| Algorithm in source, configuration, or the kernel | `cryptographic-asset`, `assetType: algorithm` |
| X.509 certificate | `assetType: certificate` with subject, issuer, validity, `signatureAlgorithmRef`, `subjectPublicKeyRef`, and the SHA-256 hash; plus one `related-crypto-material` public key with its `size` and `algorithmRef` |
| OpenSSH host key | `assetType: related-crypto-material`, `type: public-key`, `size`, `algorithmRef` |
| TLS or SSH usage and policy | `assetType: protocol`, `type: tls` or `ssh` |
| Cryptographic library | `library` with its SHA-256 hash |
| Tool or process using a cryptographic library | `application` |
| Policy file, certificate store | `file` |
| Operating-system FIPS setting | `data` (configuration) |

Each asset of `evaluation.json` is exactly one component, marked with the
property `veloce:label`. Its `veloce:classification`, `veloce:risk`,
`veloce:priority`, and `veloce:target` properties carry the migration
evaluation. `metadata.component` is the scanned computer or folder,
`metadata.properties` lists the scope, the operating system, and every blind
spot.

## Algorithm names

CycloneDX 1.6 does not prescribe names. The official naming registry arrived
with CycloneDX 1.7. qSearch uses the names the 1.6 tools already exchange:
`RSA`, `RSA-2048`, `DSA`, `DH`, `ECDSA`, `ECDH`, `EC-secp256r1`, `Ed25519`,
`X25519`, `3DES`, `RC4`, `MD5`, `ML-KEM`, `ML-KEM-768`, `ML-DSA-65`,
`X25519MLKEM768`. Certificate signature algorithms use the registry pattern
with their OID, for example `RSA-PKCS1-1.5-SHA-256`
(`1.2.840.113549.1.1.11`).

## Consumers

| Tool | Status |
|---|---|
| SandboxAQ AQtive Guard | Documents import of CycloneDX 1.6 CBOM in JSON (Data Sources, CBOM, Upload). Its published mapping covers the primitives `block-cipher`, `ae`, `stream-cipher`, `pke`, `kdf`, `mac`, `hash`, `signature`, and private and secret keys. It does not list `kem`, `key-agree`, certificates, or protocols, so those components may be ignored. SandboxAQ states that only output of IBM's scanner was validated for 1.6. IBM's scanner (Sonar Cryptography) writes the same `key-agree` and `kem` primitives for ECDH, DH and ML-KEM, so those follow the validated output. The JSF `signature` of a signed CBOM is part of the 1.6 schema; the page does not say whether AQtive Guard reads or ignores it. **Not test-uploaded by Lightrider.** |
| IBM cbomkit and cbomkit-theia | The file meets the viewer's validity checks (serial number, version, `bom-ref`, `cryptoProperties`). Components that are not cryptographic assets are skipped by the viewer. Not test-loaded by Lightrider |
| OWASP Dependency-Track 4.x | Accepts 1.6 files but does not support `cryptographic-asset` components. Do not expect a CBOM to load there |
| IBM Guardium Cryptography Manager, Entrust, others | CBOM import is announced; version and field constraints are not public |

A first upload to AQtive Guard is the open acceptance step. Which fields it
matches on (`name`, `oid`, `parameterSetIdentifier`) is not published.

## Check a file

```bash
python3 -m pytest tests/test_gate_g2_cbom.py -q
```
