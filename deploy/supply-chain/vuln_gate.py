#!/usr/bin/env python3
"""Policy of the release image vulnerability scan (ADR-0078; specification
section 8.4 and the WS12 acceptance criterion "the vulnerability scan has no
critical finding").

    vuln_gate.py --images images.txt --exceptions vuln-exceptions.json \\
        --out <dir> [--scanner TEXT] [--db-updated TEXT] [--today YYYY-MM-DD]

images.txt has one line per scanned platform image, written by vuln-scan.sh:
"<ref>@<index digest> <platform> <platform digest> <Trivy JSON file>", the
file relative to the directory of images.txt.

Policy:

- A vulnerability of severity CRITICAL with a fix available (Trivy status
  "fixed" or a fixed version) fails the scan unless a valid exception covers
  it.
- HIGH vulnerabilities with a fix are reported and annotated as warnings;
  vulnerabilities without a fix, of any severity, are reported only.
- An operating system past its end of life (Trivy "EOSL") is reported as a
  warning: its vulnerabilities are no longer tracked, so a clean result there
  means little.
- Exceptions (vuln-exceptions.json) need a reason and an expiry date at most
  EXCEPTION_MAX_DAYS ahead; an expired exception no longer applies and is
  reported, as is one that matches nothing.

Writes <out>/report.md (Markdown, for the release asset and the job summary)
and <out>/summary.txt (one line, for the release notes). Exit codes: 0 pass,
1 a blocking finding, 2 invalid input (missing report, malformed exceptions).
Python standard library only.
"""

import argparse
import datetime
import json
import os
import re
import sys

EXCEPTION_MAX_DAYS = 180
# High findings printed to the log (all are in report.md).
MAX_HIGH_LINES = 20
EXCEPTION_KEYS = {"id", "images", "package", "reason", "expires"}
ID_PATTERN = re.compile(r"^[A-Z][A-Z0-9]*-[0-9A-Za-z][0-9A-Za-z-]*$")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


class InputError(Exception):
    pass


def load_exceptions(path, today):
    """Returns (valid, expired) lists of exception dicts; raises InputError."""
    try:
        with open(path) as f:
            doc = json.load(f)
    except (OSError, ValueError) as e:
        raise InputError(f"{path}: {e}") from e
    if not isinstance(doc, dict) or not isinstance(doc.get("exceptions"), list):
        raise InputError(f'{path}: expected an object with an "exceptions" list')
    valid, expired, errors = [], [], []
    for i, e in enumerate(doc["exceptions"]):
        where = f"{path}: exception {i + 1}"
        if not isinstance(e, dict):
            errors.append(f"{where}: not an object")
            continue
        unknown = set(e) - EXCEPTION_KEYS
        if unknown:
            errors.append(f"{where}: unknown keys {sorted(unknown)}")
        vid = e.get("id")
        if not isinstance(vid, str) or not ID_PATTERN.match(vid):
            errors.append(f"{where}: id must be a vulnerability ID such as CVE-2026-12345")
        images = e.get("images", [])
        if not isinstance(images, list) or not all(isinstance(x, str) and x for x in images):
            errors.append(f"{where}: images must be a list of image names (empty or absent: every image)")
        if "package" in e and (not isinstance(e["package"], str) or not e["package"]):
            errors.append(f"{where}: package must be a package name")
        reason = e.get("reason")
        if not isinstance(reason, str) or len(reason.strip()) < 20:
            errors.append(f"{where}: reason must explain why the finding is accepted (at least 20 characters)")
        try:
            expires = datetime.date.fromisoformat(e.get("expires", ""))
        except (TypeError, ValueError):
            errors.append(f"{where}: expires must be a date YYYY-MM-DD")
            continue
        if expires > today + datetime.timedelta(days=EXCEPTION_MAX_DAYS):
            errors.append(f"{where}: expires {expires} is more than {EXCEPTION_MAX_DAYS} days ahead")
            continue
        (expired if expires < today else valid).append(e)
    if errors:
        raise InputError("\n".join(errors))
    return valid, expired


def load_images(path):
    """Returns [(ref, platform, digest, json path)]; raises InputError."""
    base = os.path.dirname(os.path.abspath(path))
    rows = []
    try:
        with open(path) as f:
            lines = [line.split() for line in f if line.strip()]
    except OSError as e:
        raise InputError(f"{path}: {e}") from e
    for fields in lines:
        if len(fields) != 4:
            raise InputError(f"{path}: malformed line {' '.join(fields)!r}")
        ref, platform, digest, report = fields
        rows.append((ref, platform, digest, os.path.join(base, report)))
    if not rows:
        raise InputError(f"{path}: no image")
    return rows


def image_name(ref):
    r = ref.split("@", 1)[0]
    r = r.rsplit("/", 1)[-1]
    return r.split(":", 1)[0]


def has_fix(v):
    return v.get("Status") == "fixed" or bool(v.get("FixedVersion"))


def findings(report_path):
    """Returns (os description, eosl flag, list of finding dicts)."""
    try:
        with open(report_path) as f:
            doc = json.load(f)
    except (OSError, ValueError) as e:
        raise InputError(f"{report_path}: {e}") from e
    if not isinstance(doc, dict) or ("Results" not in doc and "ArtifactName" not in doc):
        raise InputError(f"{report_path}: not a Trivy JSON report")
    os_info = (doc.get("Metadata") or {}).get("OS") or {}
    os_desc = " ".join(x for x in (os_info.get("Family"), os_info.get("Name")) if x) or "-"
    out = []
    for result in doc.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            sev = (v.get("Severity") or "UNKNOWN").upper()
            out.append({
                "id": v.get("VulnerabilityID", "?"),
                "package": v.get("PkgName", "?"),
                "installed": v.get("InstalledVersion", ""),
                "fixed": v.get("FixedVersion", ""),
                "severity": sev if sev in SEVERITIES else "UNKNOWN",
                "fix": has_fix(v),
                "target": result.get("Target", ""),
                "title": (v.get("Title") or "").replace("|", "/").replace("\n", " ")[:120],
            })
    return os_desc, bool(os_info.get("EOSL")), out


def matches(exc, image, f):
    if exc["id"] != f["id"]:
        return False
    if exc.get("images") and image not in exc["images"]:
        return False
    if exc.get("package") and exc["package"] != f["package"]:
        return False
    return True


def evaluate(images, valid, expired):
    """Returns the evaluation as a dict (rows per platform image, grouped findings, warnings)."""
    rows, grouped, warnings = [], {}, []
    used = set()
    for ref, platform, digest, report in images:
        name = image_name(ref)
        os_desc, eosl, found = findings(report)
        if eosl:
            warnings.append(f"{name} ({platform}): the operating system {os_desc} is past its end of life; "
                            "its vulnerabilities are no longer tracked")
        counts = {"blocking": 0, "excepted": 0}
        for sev in SEVERITIES:
            counts[sev, True] = counts[sev, False] = 0
        for f in found:
            exc = next((i for i, e in enumerate(valid) if matches(e, name, f)), None)
            if exc is not None:
                used.add(exc)
                cls = "excepted"
            elif f["severity"] == "CRITICAL" and f["fix"]:
                cls = "blocking"
            elif f["severity"] == "HIGH" and f["fix"]:
                cls = "high"
            elif f["severity"] in ("CRITICAL", "HIGH"):
                cls = "nofix"
            else:
                cls = None
            counts[f["severity"], f["fix"]] += 1
            if cls in ("blocking", "excepted"):
                counts[cls] += 1
            if cls:
                key = (cls, name, f["id"], f["package"], f["installed"], f["target"].split(" (")[0])
                g = grouped.setdefault(key, dict(f, image=name, cls=cls, platforms=[]))
                if platform not in g["platforms"]:
                    g["platforms"].append(platform)
        rows.append({"image": name, "platform": platform, "digest": digest, "os": os_desc,
                     "eosl": eosl, "counts": counts})
    for e in expired:
        warnings.append(f"exception {e['id']} expired on {e['expires']} and no longer applies")
    for i, e in enumerate(valid):
        if i not in used:
            warnings.append(f"exception {e['id']} (expires {e['expires']}) matches no finding; remove it")
    return {"rows": rows, "findings": list(grouped.values()), "warnings": warnings}


def summary_line(ev, scanner, db_updated):
    def n(cls):
        return sum(1 for f in ev["findings"] if f["cls"] == cls)

    status = "FAIL" if n("blocking") else "PASS"
    return (f"{status}: {n('blocking')} critical with a fix, {n('high')} high with a fix, "
            f"{n('nofix')} critical or high without a fix, {n('excepted')} excepted "
            f"({len(ev['rows'])} platform images; {scanner}, database {db_updated})")


def finding_table(fs):
    lines = ["| Image | Platforms | Severity | ID | Package | Installed | Fixed in | Target | Title |",
             "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for f in sorted(fs, key=lambda f: (f["image"], SEVERITIES.index(f["severity"]), f["id"], f["package"])):
        plats = ", ".join(sorted(p.split("/")[-1] for p in f["platforms"]))
        lines.append(f"| {f['image']} | {plats} | {f['severity']} | {f['id']} | {f['package']} | "
                     f"{f['installed']} | {f['fixed'] or '-'} | {f['target'].split(' (')[0]} | {f['title']} |")
    return lines


def report_md(ev, scanner, db_updated):
    by = {}
    for f in ev["findings"]:
        by.setdefault(f["cls"], []).append(f)
    out = ["# Image vulnerability scan", "",
           f"Result: **{summary_line(ev, scanner, db_updated)}**", "",
           "Policy (ADR-0078): a CRITICAL vulnerability with a fix available fails the release unless "
           "`deploy/supply-chain/vuln-exceptions.json` has a valid exception for it; HIGH vulnerabilities "
           "with a fix and all vulnerabilities without a fix are reported. The counts per platform image include "
           "findings covered by an exception.", "",
           "| Image | Platform | Digest | OS | Critical (fix / no fix) | High (fix / no fix) | Medium | Low | Unknown | Excepted |",
           "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for r in ev["rows"]:
        c = r["counts"]
        os_desc = r["os"] + (" (end of life)" if r["eosl"] else "")
        out.append(f"| {r['image']} | {r['platform']} | `{r['digest']}` | {os_desc} | "
                   f"{c['CRITICAL', True]} / {c['CRITICAL', False]} | {c['HIGH', True]} / {c['HIGH', False]} | "
                   f"{c['MEDIUM', True] + c['MEDIUM', False]} | {c['LOW', True] + c['LOW', False]} | "
                   f"{c['UNKNOWN', True] + c['UNKNOWN', False]} | {c['excepted']} |")
    sections = (("blocking", "Blocking: critical with a fix"), ("excepted", "Covered by an exception"),
                ("high", "High with a fix (reported)"), ("nofix", "Critical or high without a fix (reported)"))
    for cls, title in sections:
        if by.get(cls):
            out += ["", f"## {title}", ""] + finding_table(by[cls])
    if ev["warnings"]:
        out += ["", "## Warnings", ""] + [f"- {w}" for w in ev["warnings"]]
    out += ["", "The full findings of every platform image are in the `.trivy.json`, `.sarif` and `.txt` files "
            "next to this report."]
    return "\n".join(out) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--images", required=True)
    ap.add_argument("--exceptions", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--scanner", default="Trivy")
    ap.add_argument("--db-updated", default="unknown")
    ap.add_argument("--today", type=datetime.date.fromisoformat, default=datetime.date.today())
    args = ap.parse_args(argv)
    annotate = os.environ.get("GITHUB_ACTIONS") == "true"
    try:
        valid, expired = load_exceptions(args.exceptions, args.today)
        ev = evaluate(load_images(args.images), valid, expired)
    except InputError as e:
        print(f"vulnerability scan: FAIL: {e}", file=sys.stderr)
        return 2
    os.makedirs(args.out, exist_ok=True)
    line = summary_line(ev, args.scanner, args.db_updated)
    with open(os.path.join(args.out, "report.md"), "w") as f:
        f.write(report_md(ev, args.scanner, args.db_updated))
    with open(os.path.join(args.out, "summary.txt"), "w") as f:
        f.write(line + "\n")
    highs = 0
    for f_ in ev["findings"]:
        if f_["cls"] not in ("blocking", "high"):
            continue
        level = "error" if f_["cls"] == "blocking" else "warning"
        if level == "warning":
            highs += 1
            if highs > MAX_HIGH_LINES:
                continue
        msg = (f"{f_['image']}: {f_['severity']} {f_['id']} in {f_['package']} {f_['installed']}, "
               f"fixed in {f_['fixed']}")
        print(f"::{level}::{msg}" if annotate else f"{level}: {msg}")
    if highs > MAX_HIGH_LINES:
        msg = f"{highs - MAX_HIGH_LINES} more high vulnerabilities with a fix; see report.md"
        print(f"::warning::{msg}" if annotate else f"warning: {msg}")
    for w in ev["warnings"]:
        print(f"::warning::{w}" if annotate else f"warning: {w}")
    print(line)
    return 1 if line.startswith("FAIL") else 0


if __name__ == "__main__":
    sys.exit(main())
