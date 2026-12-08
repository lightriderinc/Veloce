# qSearch and the CISA strategy for automated discovery and inventory tools

Reference: CISA, *Strategy for Migrating to Automated Post-Quantum
Cryptography Discovery and Inventory Tools*, 15 August 2024. The strategy
supports the inventory that OMB Memorandum M-23-02, Section II, requires of
federal civilian agencies, and it defines the role of an automated
cryptography discovery and inventory (ACDI) tool. qSearch is an ACDI tool in
that sense. This page states what qSearch collects, what it does not, and
where each item appears in the report.

## The nine data items of M-23-02 Section II

The strategy states that three of the nine items can be collected by ACDI
tools and that the other six are collected by manual means.

| Item | Content | Collected by | In the qSearch report |
|---|---|---|---|
| 1 | FISMA system identifier | Manual | From the inventory profile, otherwise an empty column |
| 2 | FIPS 199 categorization (Low, Moderate, High) | Manual | From the inventory profile, otherwise empty |
| 3 | HVA identifier | Manual | From the inventory profile, otherwise empty |
| 4 | Algorithm, service provided, length of the associated keys | **qSearch** | `cryptographic_algorithm`, `service_provided`, `key_length_bits` |
| 5 | Software package: COTS, GOTS, or other, and the vendor or developer | **qSearch**, where the package is identified | `software_package`, `software_package_type`, `software_package_vendor` |
| 6 | Operating system with major and minor version | **qSearch** | `operating_system` |
| 7 | Hosting (agency, commercial cloud, government cloud, hybrid) | Manual | From the inventory profile, otherwise empty |
| 8 | Data lifecycle and time to live | Manual | From the inventory profile, otherwise empty |
| 9 | Notes | Manual | From the inventory profile, otherwise empty |

### Item 4

- **Algorithm.** The algorithm qSearch observed. `appendix_b_algorithm` is
  true for the public-key algorithms of M-23-02 Appendix B and false for
  legacy symmetric ciphers and digests (3DES, RC4, MD5) that qSearch also
  reports.
- **Service provided.** One or more of the three services M-23-02 names:
  `creation and exchange of encryption keys`, `encrypted connections`,
  `creation and validation of digital signatures`. A finding that maps to
  none of them says so.
- **Key length.** Read from the object when it carries the length: X.509
  certificates (RSA modulus, named curve, DSA and DH parameters) and OpenSSH
  host keys. Taken from the algorithm name when the name fixes it (RSA-2048,
  P-256, X25519, Ed25519). Empty when it is not determined; a source-code
  match such as `RSA_generate_key` does not state a length.
  `counts.key_length_not_determined` gives the number of such entries.

### Item 5

qSearch names the package for cryptographic libraries, the operating-system
kernel, the OpenSSH server, and the Windows certificate stores. For source,
configuration, and certificate files in a scanned folder the tool cannot
tell who built the software: the type is `not determined` unless the
inventory profile supplies it.

### Item 6

Linux: `NAME` and `VERSION_ID` of `/etc/os-release`, with the kernel release.
Windows: the product name and the version reported by `ver` (major, minor,
build, revision). macOS: `sw_vers`.

## Discovery types

The strategy lists four discovery types: network, file system, database
system, and software package. `discovery_coverage` in
`m2302-inventory.json` states which of them a run covered.

| Type | qSearch |
|---|---|
| File system | Covered: source, configuration, certificate, and key files in the scanned folders; certificate stores and SSH configuration of the computer |
| Software package | Covered by `qsearch system` and `qsearch auto`: installed cryptographic libraries and tools, kernel algorithms, processes with a cryptographic library loaded. Algorithms embedded in other software packages are not determined |
| Network | Not covered. qSearch does not observe traffic or probe endpoints |
| Database system | Not covered |

The strategy notes that embedded cryptography in software packages, custom
applications, and some operating systems may not be discoverable by
automated tools and may need vendor information and manual tracking. The
same limit applies to qSearch. Locations a run could not read are listed as
blind spots in `evaluation.json` and in the CBOM metadata.

## Report files

| File | Use |
|---|---|
| `m2302-inventory.json` | One entry per cryptographic system that uses quantum-vulnerable cryptography, with items 4, 5, 6, the manual items, the coverage statement, and the counts |
| `m2302-inventory.csv` | The same entries as a spreadsheet: one column per item, in item order. The manual columns are for review and entry before submission |

The strategy describes reporting through a spreadsheet form (CyberScope)
after manual review and entry. The CSV is an input to that step. qSearch does
not submit anything, and it has no CDM dashboard integration; the strategy
lists that integration as future CISA work.

## Inventory profile (manual items)

Items 1, 2, 3, 7, 8, and 9 can be supplied once in a JSON file. Every key is
optional.

```json
{
  "fisma_system_id": "FISMA-0042",
  "fips199_categorization": "High",
  "hva_identifier": "HVA-7",
  "hosting": "Agency, on premise",
  "data_lifecycle": "Personnel records; protect until 2050",
  "notes": "",
  "software_package_type": "Other (custom software)",
  "software_package_vendor": "Agency development team"
}
```

- Command line: `qsearch auto --inventory-profile inventory-profile.json`
  (also accepted by `scan` and `system`).
- Veloce Desktop: save the file as `inventory-profile.json` in the report
  folder (`Documents\Veloce Reports` on Windows, `~/Documents/Veloce Reports`
  elsewhere). Every scan then uses it.

`software_package_type` and `software_package_vendor` apply only to entries
whose package qSearch did not identify.

## Recurring inventory

M-23-02 requires an annual inventory, and the strategy's goal is to assess
progress over time. Veloce Desktop repeats discovery on the scan schedule the
client sets (15 minutes to 366 days, default 24 hours; `Scan schedule` on the
qSearch page). Each run replaces the automatic report; copy a report folder to
keep a dated record.

## What this is not

qSearch output supports an agency inventory. It is not a CyberScope
submission, it is not on the CDM approved products list, and the strategy
does not define a certification for ACDI tools.
