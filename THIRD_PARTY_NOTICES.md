# Third-party notices

Veloce PQC SDK, Lightrider Inc.

## wolfSSL / wolfCrypt

Veloce is built with wolfCrypt (FIPS 140-3 certificate #4718), module
version 5.2.1, library wolfSSL 5.9.2.

Copyright (c) 2006-2026 wolfSSL Inc. All rights reserved.

wolfSSL and wolfCrypt are distributed inside Veloce as object code only,
under the commercial license agreement between Lightrider Inc and wolfSSL
Inc (Agreement v.01-24). The Lightrider EULA licenses Veloce and does not
sublicense wolfSSL. wolfSSL source code is confidential to that agreement
and is never included in any Veloce distribution, repository, or archive.

The Veloce PQC provider (libveloce-pqc) is compiled from wolfSSL
ML-KEM / ML-DSA / SHA-3 sources of the same release and distributed as
object code under the same agreement.

## tree-sitter (qSearch code parsing, compiled into qsearch)

qSearch 1.6.0 parses source code with tree-sitter to tell a use of an
algorithm from a mention of it (`qsearch/src/syntax.rs`). Compiled into the
`qsearch` binary, exact versions pinned in `qsearch/Cargo.lock`:
tree-sitter 0.27.2 and the grammars for Python, JavaScript, TypeScript, Go,
Java, C#, C, C++, Rust, PHP and Ruby (MIT); with their dependencies regex,
aho-corasick, memchr, serde_json, streaming-iterator, cc, shlex and
find-msvc-tools (MIT or Apache-2.0, or Unlicense or MIT). A release must
carry the MIT notice of each (`cargo about` or the crates' LICENSE files).

## OpenSSL (optional, post-quantum TLS check)

The desktop post-quantum TLS check runs the OpenSSL 3.5+ command-line program
(`desktop/veloce_connect/pqctls.py`). OpenSSL is licensed under the Apache
License 2.0 (https://www.openssl.org/source/license.html). Veloce does not
include OpenSSL source. A release built with `build-release.ps1 -OpenSslDir`
bundles the given OpenSSL binaries unmodified in the `openssl` folder of the
payload; such a release must also carry OpenSSL's LICENSE.txt. Otherwise
Veloce uses the OpenSSL already installed on the computer.

## qSearch collector integrations (planned, spec 4.1)

Collector adapters are limited by policy to Apache-2.0, MIT, or BSD
licensed tools. Bundling decisions for CryptoScan, Zeek, Suricata, and
TShark/Npcap are pending legal review (GPL components are not bundled;
fallback is bring-your-own-collector integration). No third-party collector
is bundled in this release.

## Rust and Python components

qSearch and the Veloce CLI are standard-library-only Rust programs; the
Python SDK is standard-library-only Python. No third-party packages are
vendored.

## CycloneDX JSON schema (test fixture only)

`tests/schemas/cyclonedx/` holds unmodified copies of the CycloneDX 1.6 JSON
schema files (OWASP Foundation, Apache-2.0,
https://github.com/CycloneDX/specification). They are used by the test suite
to validate the CBOM files and are not part of any Veloce distribution.

## Public Suffix List

`desktop/veloce_connect/publicsuffix.py` contains the rules of the Public Suffix List (https://publicsuffix.org/, publicsuffix/list commit 79cdcf4501bbcdc632b0d563041d6a1612edfd06), used to group host names seen in network traffic into sites. The list is subject to the terms of the Mozilla Public License, v. 2.0; a copy is at https://mozilla.org/MPL/2.0/. The rules are included unmodified except that comments were removed and internationalized labels are written in their ASCII (punycode) form.

## Fonts (desktop interface)

The desktop interface bundles WOFF2 copies of these typefaces in
`desktop/static/fonts/`, all licensed under the SIL Open Font License,
Version 1.1 (https://openfontlicense.org):

- **IBM Plex Sans** (variable) and **IBM Plex Mono** (Regular).
  Copyright © 2017 IBM Corp. with Reserved Font Name "Plex".
  License: `desktop/static/fonts/OFL-IBM-Plex.txt`.
- **Science Gothic** (variable).
  Copyright 2024 Font Detective LLC
  (https://github.com/googlefonts/science-gothic).
  License: `desktop/static/fonts/OFL-Science-Gothic.txt`.

The license files ship with the fonts in every desktop release, which
includes the whole `desktop/static` folder. The fonts are not sold on their
own.
