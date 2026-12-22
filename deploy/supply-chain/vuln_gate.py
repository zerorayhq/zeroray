#!/usr/bin/env python3
"""Policy of the release image vulnerability scan (ADR-0078 with its amendment
of 2026-12-10; specification section 8.4, NFR-SEC-05 and the WS12 acceptance
criterion "the vulnerability scan has no CRITICAL or HIGH finding with a fix
available", issue #292).

    vuln_gate.py --images images.txt --exceptions vuln-exceptions.json \\
        --out <dir> [--scanner TEXT] [--db-updated TEXT] [--today YYYY-MM-DD]

images.txt has one line per scanned platform image, written by vuln-scan.sh:
"<ref>@<index digest> <platform> <platform digest> <Trivy JSON file>", the
file relative to the directory of images.txt.

Policy:

- A vulnerability of severity CRITICAL or HIGH with a fix available (Trivy
  status "fixed" or a fixed version) fails the scan unless a valid exception
  covers it.
- Vulnerabilities without a fix, of any severity, and MEDIUM, LOW and
  UNKNOWN ones with a fix are reported only.
- An operating system past its end of life (Trivy "EOSL") fails the scan
  unless an end-of-life exception names the image: the scanner still checks
  the distribution's frozen security data, but misses every vulnerability
  published after the end of life, so a clean result there means little.
- A report without results, or with a detected operating system but no
  result for its packages, is refused (the image was not really scanned).
- Exceptions (vuln-exceptions.json) are of two kinds. A vulnerability
  exception names the vulnerability ID, the images and the package; an
  end-of-life exception has "eosl": true and the images. Both need a reason
  and an expiry date, at most EXCEPTION_MAX_DAYS (vulnerability) or
  EOSL_EXCEPTION_MAX_DAYS (end of life) ahead; an expired exception no longer
  applies and is reported, as is one that matches nothing.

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
# An end-of-life base gets shorter exceptions: it stays an open finding (F13)
# that needs a plan, not a standing acceptance.
EOSL_EXCEPTION_MAX_DAYS = 90
# Severities that block when a fix is available and no exception covers them.
BLOCKING_SEVERITIES = ("CRITICAL", "HIGH")
# Blocking findings printed to the log (all are in report.md).
MAX_LOG_LINES = 20
VULN_EXCEPTION_KEYS = {"id", "images", "package", "reason", "expires"}
EOSL_EXCEPTION_KEYS = {"eosl", "images", "reason", "expires"}
ID_PATTERN = re.compile(r"^[A-Z][A-Z0-9]*-[0-9A-Za-z][0-9A-Za-z-]*$")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


class InputError(Exception):
    pass


def exception_label(e):
    if e.get("eosl"):
        return f"end-of-life base of {', '.join(e['images'])}"
    return f"{e['id']} ({', '.join(e['images'])}, {e['package']})"


def check_exception(e, where, today):
    """Returns (errors, expires date or None) for one exception entry."""
    errors = []
    eosl = e.get("eosl") is True
    allowed = EOSL_EXCEPTION_KEYS if eosl else VULN_EXCEPTION_KEYS
    unknown = set(e) - allowed
    if unknown:
        errors.append(f"{where}: unknown keys {sorted(unknown)}"
                      + (" (an end-of-life exception has eosl, images, reason and expires)" if eosl else ""))
    if "eosl" in e and not eosl:
        errors.append(f"{where}: eosl must be true")
    if not eosl:
        vid = e.get("id")
        if not isinstance(vid, str) or not ID_PATTERN.match(vid):
            errors.append(f"{where}: id must be a vulnerability ID such as CVE-2026-12345")
        if not isinstance(e.get("package"), str) or not e.get("package"):
            errors.append(f"{where}: package must name the affected package")
    images = e.get("images")
    if not isinstance(images, list) or not images or not all(isinstance(x, str) and x for x in images):
        errors.append(f"{where}: images must be a non-empty list of image names")
    reason = e.get("reason")
    if not isinstance(reason, str) or len(reason.strip()) < 20:
        errors.append(f"{where}: reason must explain why the finding is accepted (at least 20 characters)")
    try:
        expires = datetime.date.fromisoformat(e.get("expires", ""))
    except (TypeError, ValueError):
        return errors + [f"{where}: expires must be a date YYYY-MM-DD"], None
    limit = EOSL_EXCEPTION_MAX_DAYS if eosl else EXCEPTION_MAX_DAYS
    if expires > today + datetime.timedelta(days=limit):
        errors.append(f"{where}: expires {expires} is more than {limit} days ahead")
    return errors, expires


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
        errs, expires = check_exception(e, where, today)
        errors += errs
        if not errs:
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
    """Returns (os description, eosl flag, list of finding dicts).

    Refuses a report that has no results at all, or that detected an
    operating system but has no result for its packages: such a report
    means the scan did not look at the image, not that the image is clean.
    """
    try:
        with open(report_path) as f:
            doc = json.load(f)
    except (OSError, ValueError) as e:
        raise InputError(f"{report_path}: {e}") from e
    if not isinstance(doc, dict) or "ArtifactName" not in doc:
        raise InputError(f"{report_path}: not a Trivy JSON report")
    results = doc.get("Results")
    if not isinstance(results, list) or not results:
        raise InputError(f"{report_path}: the report has no results; the image was not scanned")
    os_info = (doc.get("Metadata") or {}).get("OS") or {}
    if os_info and not any(isinstance(r, dict) and r.get("Class") == "os-pkgs" for r in results):
        raise InputError(f"{report_path}: the scanner detected an operating system but reported no result "
                         "for its packages")
    os_desc = " ".join(x for x in (os_info.get("Family"), os_info.get("Name")) if x) or "-"
    out = []
    for result in results:
        os_pkgs = result.get("Class") == "os-pkgs"
        for v in result.get("Vulnerabilities") or []:
            sev = (v.get("Severity") or "UNKNOWN").upper()
            out.append({
                "id": v.get("VulnerabilityID", "?"),
                "package": v.get("PkgName", "?"),
                "installed": v.get("InstalledVersion", ""),
                "fixed": v.get("FixedVersion", ""),
                "severity": sev if sev in SEVERITIES else "UNKNOWN",
                "fix": has_fix(v),
                # The OS target names the per-platform image digest; report
                # rows merge platforms, so it is shown as "OS packages".
                "target": "OS packages" if os_pkgs else result.get("Target", ""),
                "title": (v.get("Title") or "").replace("|", "/").replace("\n", " ")[:120],
            })
    return os_desc, bool(os_info.get("EOSL")), out


def matches(exc, image, f):
    return (not exc.get("eosl") and exc["id"] == f["id"] and image in exc["images"]
            and exc["package"] == f["package"])


def evaluate(images, valid, expired):
    """Returns the evaluation as a dict (rows per platform image, grouped findings, end-of-life bases,
    warnings)."""
    rows, grouped, warnings, eosl_rows = [], {}, [], []
    used = set()
    for ref, platform, digest, report in images:
        name = image_name(ref)
        os_desc, eosl, found = findings(report)
        eosl_exc = None
        if eosl:
            eosl_exc = next((i for i, e in enumerate(valid) if e.get("eosl") and name in e["images"]), None)
            if eosl_exc is not None:
                used.add(eosl_exc)
            eosl_rows.append({"image": name, "platform": platform, "os": os_desc,
                              "exception": valid[eosl_exc] if eosl_exc is not None else None})
        counts = {"blocking": 0, "excepted": 0}
        for sev in SEVERITIES:
            counts[sev, True] = counts[sev, False] = 0
        for f in found:
            exc = next((i for i, e in enumerate(valid) if matches(e, name, f)), None)
            if exc is not None:
                used.add(exc)
                cls = "excepted"
            elif f["severity"] in BLOCKING_SEVERITIES and f["fix"]:
                cls = "blocking"
            elif f["severity"] in BLOCKING_SEVERITIES:
                cls = "nofix"
            else:
                cls = None
            counts[f["severity"], f["fix"]] += 1
            if cls in ("blocking", "excepted"):
                counts[cls] += 1
            if cls:
                # One finding per image, vulnerability and package, whatever
                # the platform or the binary it was found in.
                key = (cls, name, f["id"], f["package"])
                g = grouped.setdefault(key, dict(f, image=name, cls=cls, platforms=[], installed=[], fixed=[],
                                                 targets=[]))
                for field, value in (("platforms", platform), ("installed", f["installed"]),
                                     ("fixed", f["fixed"]), ("targets", f["target"])):
                    if value and value not in g[field]:
                        g[field].append(value)
        rows.append({"image": name, "platform": platform, "digest": digest, "os": os_desc,
                     "eosl": eosl, "eosl_excepted": eosl_exc is not None, "counts": counts})
    for e in expired:
        warnings.append(f"exception {exception_label(e)} expired on {e['expires']} and no longer applies")
    for i, e in enumerate(valid):
        if i not in used:
            warnings.append(f"exception {exception_label(e)} (expires {e['expires']}) matches no finding; remove it")
    return {"rows": rows, "findings": list(grouped.values()), "eosl": eosl_rows, "warnings": warnings}


def summary_line(ev, scanner, db_updated):
    def n(cls, severity=None):
        return sum(1 for f in ev["findings"] if f["cls"] == cls and severity in (None, f["severity"]))

    eosl_open = sorted({r["image"] for r in ev["eosl"] if r["exception"] is None})
    status = "FAIL" if n("blocking") or eosl_open else "PASS"
    eosl = f", end-of-life base without an exception: {', '.join(eosl_open)}" if eosl_open else ""
    return (f"{status}: {n('blocking', 'CRITICAL')} critical with a fix, {n('blocking', 'HIGH')} high with a fix, "
            f"{n('nofix')} critical or high without a fix, {n('excepted')} excepted{eosl} "
            f"({len(ev['rows'])} platform images; {scanner}, database {db_updated})")


def finding_table(fs):
    lines = ["| Image | Platforms | Severity | ID | Package | Installed | Fixed in | Found in | Title |",
             "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for f in sorted(fs, key=lambda f: (f["image"], SEVERITIES.index(f["severity"]), f["id"], f["package"])):
        plats = ", ".join(sorted(p.split("/", 1)[-1] for p in f["platforms"]))
        lines.append(f"| {f['image']} | {plats} | {f['severity']} | {f['id']} | {f['package']} | "
                     f"{', '.join(f['installed'])} | {', '.join(f['fixed']) or '-'} | {', '.join(f['targets'])} | "
                     f"{f['title']} |")
    return lines


def report_md(ev, scanner, db_updated):
    by = {}
    for f in ev["findings"]:
        by.setdefault(f["cls"], []).append(f)
    out = ["# Image vulnerability scan", "",
           f"Result: **{summary_line(ev, scanner, db_updated)}**", "",
           "Policy (ADR-0078): a CRITICAL or HIGH vulnerability with a fix available, or an operating system "
           "past its end of life, fails the release unless `deploy/supply-chain/vuln-exceptions.json` has a "
           "valid, expiring exception for it; vulnerabilities without a fix and lower severities are reported. "
           "The counts per platform image include findings covered by an exception.", "",
           "| Image | Platform | Digest | OS | Critical (fix / no fix) | High (fix / no fix) | Medium | Low | Unknown | Excepted |",
           "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for r in ev["rows"]:
        c = r["counts"]
        os_desc = r["os"] + ((" (end of life, excepted)" if r["eosl_excepted"] else " (end of life)")
                             if r["eosl"] else "")
        out.append(f"| {r['image']} | {r['platform']} | `{r['digest']}` | {os_desc} | "
                   f"{c['CRITICAL', True]} / {c['CRITICAL', False]} | {c['HIGH', True]} / {c['HIGH', False]} | "
                   f"{c['MEDIUM', True] + c['MEDIUM', False]} | {c['LOW', True] + c['LOW', False]} | "
                   f"{c['UNKNOWN', True] + c['UNKNOWN', False]} | {c['excepted']} |")
    if ev["eosl"]:
        out += ["", "## End-of-life operating systems", "",
                "The scanner still checks these against the distribution's last security data, but misses "
                "every vulnerability published after the end of life. Each needs an expiring exception "
                "(`\"eosl\": true`) or the scan fails.", ""]
        for r in ev["eosl"]:
            e = r["exception"]
            state = (f"excepted until {e['expires']}: {e['reason']}" if e
                     else "**blocking: no valid end-of-life exception**")
            out.append(f"- {r['image']} ({r['platform']}), {r['os']}: {state}")
    sections = (("blocking", "Blocking: critical or high with a fix"), ("excepted", "Covered by an exception"),
                ("nofix", "Critical or high without a fix (reported)"))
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
    blocking = sorted((f_ for f_ in ev["findings"] if f_["cls"] == "blocking"),
                      key=lambda f_: (SEVERITIES.index(f_["severity"]), f_["image"], f_["id"], f_["package"]))
    for f_ in blocking[:MAX_LOG_LINES]:
        msg = (f"{f_['image']}: {f_['severity']} {f_['id']} in {f_['package']} {', '.join(f_['installed'])}, "
               f"fixed in {', '.join(f_['fixed'])}")
        print(f"::error::{msg}" if annotate else f"error: {msg}")
    if len(blocking) > MAX_LOG_LINES:
        msg = f"{len(blocking) - MAX_LOG_LINES} more blocking vulnerabilities with a fix; see report.md"
        print(f"::error::{msg}" if annotate else f"error: {msg}")
    for r in ev["eosl"]:
        e = r["exception"]
        if e:
            level, msg = "warning", (f"{r['image']} ({r['platform']}): {r['os']} is past its end of life "
                                     f"(exception until {e['expires']})")
        else:
            level, msg = "error", (f"{r['image']} ({r['platform']}): {r['os']} is past its end of life and no "
                                   "valid end-of-life exception covers it")
        print(f"::{level}::{msg}" if annotate else f"{level}: {msg}")
    for w in ev["warnings"]:
        print(f"::warning::{w}" if annotate else f"warning: {w}")
    print(line)
    return 1 if line.startswith("FAIL") else 0


if __name__ == "__main__":
    sys.exit(main())
