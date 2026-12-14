#!/usr/bin/env python3
"""qSearch accuracy benchmark: scans bench/corpus plus generated key files and
compares the findings with expected.json.

Usage: python3 bench/run_bench.py [path/to/qsearch] [--repo DIR --truth FILE]

Reports recall (expected uses found), decoys flagged, findings on lines the
answer key does not mention, and curve and key-size accuracy. Exit code is 1
when recall is below 100% or any decoy is flagged at medium or high confidence.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


def family(alg):
    a = alg.upper()
    if "X25519MLKEM768" in a or "MLKEM768X25519" in a:
        return "HYBRID"
    if a.startswith("ML-KEM") or "KYBER" in a:
        return "ML-KEM"
    if a.startswith("ML-DSA") or "DILITHIUM" in a:
        return "ML-DSA"
    if a.startswith("RSA/EC"):
        return "RSA/EC"
    if a.startswith("RSA"):
        return "RSA"
    if a.startswith(("ECDSA", "ECDH", "EC ")):
        return "ECC"
    if a.startswith(("ED25519", "EDDSA")):
        return "ED25519"
    if a.startswith("X25519"):
        return "X25519"
    for name in ("3DES", "DES", "RC4", "MD5", "SHA-1", "DSA", "DH"):
        if a == name or a.startswith(name + " ") or a.startswith(name + "-"):
            return name
    return None


def compatible(found, expected):
    return found == expected or (found == "RSA/EC" and expected in ("RSA", "ECC"))


def curve_of(alg):
    m = re.search(r"P-(256|384|521)", alg)
    return "P-" + m.group(1) if m else None


def bits_of(alg):
    m = re.search(r"-(\d{3,5})\b", alg)
    return int(m.group(1)) if m else None


def line_of(root, file, match):
    with open(os.path.join(root, file)) as f:
        lines = [i + 1 for i, l in enumerate(f) if match in l]
    if len(lines) != 1:
        raise SystemExit(f"answer key error: {match!r} occurs {len(lines)} times in {file}")
    return lines[0]


def make_keys(root, key_files):
    os.makedirs(os.path.join(root, "keys"), exist_ok=True)
    tmp = os.path.join(root, "keys", ".tmp")
    for k in key_files:
        if not k["make"]:
            continue
        out = os.path.join(root, k["file"])
        stem = out[: -len(".pub")] if out.endswith(".pub") else out
        cmd = k["make"].format(out=out, tmp=tmp, stem=stem)
        subprocess.run(cmd, shell=True, check=True, capture_output=True)
    if os.path.exists(tmp):
        os.remove(tmp)


def rel(path, root):
    p = path.replace("\\", "/")
    for prefix in (root.rstrip("/") + "/", "./"):
        if p.startswith(prefix):
            p = p[len(prefix):]
    return p


def main():
    args = sys.argv[1:]
    qsearch = args[0] if args else os.path.join(HERE, "..", "target", "release", "qsearch")
    truth = json.load(open(os.path.join(HERE, "expected.json")))
    work = tempfile.mkdtemp(prefix="qsearch-bench-")
    try:
        root = os.path.join(work, "corpus")
        shutil.copytree(os.path.join(HERE, "corpus"), root)
        make_keys(root, truth["key_files"])
        out = os.path.join(work, "out")
        subprocess.run([qsearch, "scan", root, "--out", out, "--quiet"], check=True)
        doc = json.load(open(os.path.join(out, "findings.json")))
    finally:
        pass

    findings = []
    for f in doc["findings"]:
        ev = f["source_of_evidence"]
        m = re.match(r"^(.*):(\d+)$", ev)
        findings.append({
            "file": rel(m.group(1) if m else f["asset"], root),
            "line": int(m.group(2)) if m else None,
            "family": family(f["algorithm"]),
            "alg": f["algorithm"],
            "confidence": f["confidence"],
        })

    expected = [dict(e, line=line_of(root, e["file"], e["match"])) for e in truth["findings"]]
    expected += [dict(k, line=None) for k in truth["key_files"]]
    used = set()
    missed, curve_wrong, bits_wrong = [], [], []
    for e in expected:
        hit = None
        for i, f in enumerate(findings):
            if f["file"] == e["file"] and (e["line"] is None or f["line"] == e["line"]) and f["family"] and compatible(f["family"], e["family"]):
                hit = i
                if "curve" not in e or curve_of(f["alg"]) == e["curve"]:
                    break
        if hit is None:
            missed.append(e)
            continue
        used.add(hit)
        f = findings[hit]
        if "curve" in e and curve_of(f["alg"]) != e["curve"]:
            curve_wrong.append((e, f["alg"]))
        if "bits" in e and bits_of(f["alg"]) != e["bits"]:
            bits_wrong.append((e, f["alg"]))
        # Further findings on the same line for the same expected family count as covered.
        for j, g in enumerate(findings):
            if g["file"] == f["file"] and g["line"] == f["line"] and g["family"] == f["family"]:
                used.add(j)

    decoy_lines = {(d["file"], line_of(root, d["file"], d["match"])) for d in truth["decoys"]}
    flagged, demoted = [], []
    for f in findings:
        if (f["file"], f["line"]) in decoy_lines and f["family"]:
            (demoted if f["confidence"] == "low" else flagged).append(f)
    acceptable = {(a["file"], line_of(root, a["file"], a["match"])) for a in truth.get("acceptable", [])}
    extra = [f for i, f in enumerate(findings)
             if i not in used and f["family"] and (f["file"], f["line"]) not in decoy_lines | acceptable]

    total = len(expected)
    print(f"qSearch {doc.get('tool_version')}: {len(findings)} findings in {doc['files_scanned']} files")
    print(f"Recall: {total - len(missed)}/{total} expected uses found ({100 * (total - len(missed)) / total:.0f}%)")
    print(f"Decoys flagged: {len(flagged)} (demoted to low confidence: {len(demoted)})")
    print(f"Curve wrong or missing: {len(curve_wrong)}; key size wrong or missing: {len(bits_wrong)}")
    print(f"Findings not in the answer key: {len(extra)}")
    for e in missed:
        print(f"  MISSED   {e['file']}{':' + str(e['line']) if e['line'] else ''}  {e['family']}  {e.get('match', '')}")
    for f in flagged:
        print(f"  DECOY    {f['file']}:{f['line']}  {f['alg']}")
    for e, alg in curve_wrong:
        print(f"  CURVE    {e['file']}  expected {e['curve']}, got {alg}")
    for e, alg in bits_wrong:
        print(f"  BITS     {e['file']}  expected {e['bits']}, got {alg}")
    for f in extra:
        print(f"  EXTRA    {f['file']}:{f['line']}  {f['alg']}")
    shutil.rmtree(work, ignore_errors=True)
    sys.exit(1 if missed or flagged else 0)


if __name__ == "__main__":
    main()
