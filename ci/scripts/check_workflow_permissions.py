#!/usr/bin/env python3
"""Fail when a workflow grants a sensitive token permission outside the allow-list (control OP-14).

The GITHUB_TOKEN permissions `contents: write`, `packages: write` and
`id-token: write` can publish releases, push tags and images, and obtain a
Sigstore signature of the workflow's identity (ADR-0079). Only the jobs in
ALLOWED may hold them; a new grant needs a change of this list in the same
pull request, where the reviewer sees it (issue #353, ci/README.md
"Releases").

For every workflow under .github/workflows the script reads the
workflow-level `permissions:` and each job's `permissions:`. A job without
its own block inherits the workflow-level one, and a workflow and job with
neither would get the repository's default token permissions, which this
file cannot see, so that is refused too. `write-all` grants every scope.

Usage: check_workflow_permissions.py [WORKFLOW ...]
Without arguments it checks .github/workflows/*.yml|yaml below the repository
root. Standard library only: it reads the small YAML subset that permission
blocks use (a scalar, a flow mapping or a block mapping) and refuses any
other form, so an unusual layout fails instead of being skipped.
"""

import pathlib
import re
import sys

SENSITIVE = ("contents", "packages", "id-token")

# file name -> job id (or WORKFLOW for the workflow-level block) -> the
# sensitive scopes it may hold with "write".
WORKFLOW = "(workflow)"
ALLOWED = {
    # Release: pushes images and charts, signs keylessly, creates the GitHub
    # release (ADR-0079). The preflight and the gates hold contents: read.
    "release.yml": {"release": {"contents", "packages", "id-token"}},
    # Signing dry run: scratch images and keyless signatures (ADR-0079 decision 6).
    "signing-dry-run.yml": {"dry-run": {"packages", "id-token"}},
    # GitHub Pages deployment (actions/deploy-pages needs id-token: write).
    "website.yml": {"deploy": {"id-token"}},
    # Pushes the recorded takes to a demo-videos/<run> branch for review.
    "website-demo.yml": {WORKFLOW: {"contents"}, "record": {"contents"}},
}

KEY = re.compile(r"^(?P<indent> *)(?P<key>[A-Za-z0-9_.-]+|'[^']*'|\"[^\"]*\"):(?:\s+(?P<value>.*?))?\s*$")


class PermissionsError(Exception):
    """A permissions block this script cannot read."""


def strip_comment(line):
    """Drops a trailing "# comment" outside quotes (enough for permission blocks)."""
    out, quote = [], None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def parse_value(value, where):
    """A permissions value written on the key's line: write-all, read-all or a flow mapping."""
    v = value.strip().strip("'\"")
    if v == "write-all":
        return {s: "write" for s in SENSITIVE}
    if v == "read-all":
        return {}
    if v.startswith("{") and v.endswith("}"):
        body = v[1:-1].strip()
        perms = {}
        for item in filter(None, (p.strip() for p in body.split(","))):
            k, sep, val = item.partition(":")
            if not sep:
                raise PermissionsError(f"{where}: cannot read permission {item!r}")
            perms[k.strip().strip("'\"")] = val.strip().strip("'\"")
        return perms
    raise PermissionsError(f"{where}: cannot read permissions value {value!r}")


def block(lines, start, indent, where):
    """The block mapping below lines[start] whose entries are indented deeper than indent."""
    perms = {}
    child = None
    for n in range(start + 1, len(lines)):
        raw = strip_comment(lines[n])
        if not raw.strip():
            continue
        cur = len(raw) - len(raw.lstrip(" "))
        if cur <= indent:
            break
        m = KEY.match(raw)
        if not m or (child is not None and cur != child):
            raise PermissionsError(f"{where} (line {n + 1}): cannot read {lines[n].strip()!r}")
        child = cur
        perms[m.group("key").strip("'\"")] = (m.group("value") or "").strip("'\"")
    return perms


def permissions(text, name):
    """Returns (workflow-level permissions or None, {job id: permissions or None})."""
    lines = text.splitlines()
    top, jobs = None, {}
    section = job = job_indent = own_indent = None
    for n, line in enumerate(lines):
        raw = strip_comment(line)
        if not raw.strip() or raw.lstrip().startswith("- "):
            continue
        m = KEY.match(raw)
        if not m:
            continue
        indent, key, value = len(m.group("indent")), m.group("key").strip("'\""), m.group("value")
        if indent == 0:
            section = key
            if key == "permissions":
                where = f"{name}: workflow permissions"
                top = parse_value(value, where) if value else block(lines, n, 0, where)
            continue
        if section != "jobs":
            continue
        if job_indent is None:
            job_indent = indent
        if indent == job_indent:
            job, own_indent = key, None
            jobs[job] = None
            continue
        if job is None or indent < job_indent:
            continue
        if own_indent is None:
            own_indent = indent
        # Only the job's own key, not a "permissions" deeper inside a step.
        if key == "permissions" and indent == own_indent:
            where = f"{name}: job {job} permissions"
            jobs[job] = parse_value(value, where) if value else block(lines, n, indent, where)
    return top, jobs


def writes(perms):
    return {s for s in SENSITIVE if (perms or {}).get(s) == "write"}


def check_text(text, name):
    """Returns error messages for one workflow (name is its file name)."""
    allowed = ALLOWED.get(name, {})
    try:
        top, jobs = permissions(text, name)
    except PermissionsError as err:
        return [str(err)]
    errors = []
    extra = writes(top) - allowed.get(WORKFLOW, set())
    if extra:
        errors.append(f"{name}: the workflow-level permissions grant {', '.join(f'{s}: write' for s in sorted(extra))}; "
                      "grant it only to the job that needs it and add that job to ALLOWED in "
                      "ci/scripts/check_workflow_permissions.py (control OP-14)")
    if not jobs:
        errors.append(f"{name}: no jobs found")
    for job, own in jobs.items():
        if own is None and top is None:
            errors.append(f"{name}: job {job} has no permissions and the workflow none either; "
                          "declare them (the repository default may grant write access)")
            continue
        effective = own if own is not None else top
        extra = writes(effective) - allowed.get(job, set())
        if extra:
            how = "holds" if own is not None else "inherits from the workflow-level permissions"
            errors.append(f"{name}: job {job} {how} {', '.join(f'{s}: write' for s in sorted(extra))}, "
                          "which is not in ALLOWED of ci/scripts/check_workflow_permissions.py (control OP-14)")
    return errors


def default_paths(root):
    wf = pathlib.Path(root) / ".github" / "workflows"
    return sorted(p for p in wf.iterdir() if p.suffix in (".yml", ".yaml"))


def main(argv):
    root = pathlib.Path(__file__).resolve().parents[2]
    paths = [pathlib.Path(p) for p in argv[1:]] or default_paths(root)
    errors = []
    for p in paths:
        errors += check_text(p.read_text(encoding="utf-8"), p.name)
    for e in errors:
        print(f"check_workflow_permissions: {e}", file=sys.stderr)
    if errors:
        return 1
    print(f"check_workflow_permissions: {len(paths)} workflows, sensitive write permissions only in the allowed jobs")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
