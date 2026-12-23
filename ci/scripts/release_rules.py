#!/usr/bin/env python3
"""Release preflight: the repository rules that bound the signing identity (ADR-0079, issue #353).

    release_rules.py --repo <owner/name> --tag <vX.Y.Z> [--branch main] [--summary <file>]
    release_rules.py --repo <owner/name> --tag <vX.Y.Z> --fixtures <dir>

A release is signed as release.yml@refs/tags/<tag>, so whoever can create
or move a v* tag, or change main, can obtain a release signature. This check
refuses the release unless both settings are in place:

1. Tag ruleset. An active repository (or organization) ruleset with target
   "tag" whose conditions cover refs/tags/<tag> and refs/tags/v* as a whole,
   and that restricts creation, update and deletion.
2. Protection of main. The active rules on main (rulesets) include
   pull_request, required_status_checks with at least one check,
   non_fast_forward and deletion.

It reads only public endpoints of the REST API, which the job's GITHUB_TOKEN
with contents: read may call (GH_TOKEN or GITHUB_TOKEN; without one the
anonymous rate limit applies):

    GET /repos/{repo}/rules/branches/{branch}
    GET /repos/{repo}/rulesets?targets=tag&includes_parents=true
    GET /repos/{repo}/rulesets/{id}

Classic branch protection is not accepted: its details (force pushes,
deletion, required pull requests) are readable only with administration
rights, so a read-only job cannot show that it is in place. Bypass actors are
listed when the API shows them, but not judged: GitHub shows them only to
users who can edit the ruleset.

--fixtures reads the responses from <dir> instead (tests): each path's file
name is the path with every character outside [A-Za-z0-9._-] replaced by "_",
plus ".json". --summary appends the evidence as Markdown (the job summary).
Exits 1 and names every missing setting when a rule is missing. Python
standard library only.
"""

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request

API = "https://api.github.com"
TAG_RULES = ("creation", "update", "deletion")
BRANCH_RULES = ("pull_request", "required_status_checks", "non_fast_forward", "deletion")
# A tag that every v* pattern covers but a narrower pattern (v0.*, v1.*) does
# not, to tell refs/tags/v* from a ruleset on some release tags only.
WIDE_SAMPLE = "refs/tags/v999999.0.0-zz.check"


class RulesError(Exception):
    """The API could not be read."""


def fixture_name(path):
    return re.sub(r"[^A-Za-z0-9._-]", "_", path.lstrip("/")) + ".json"


def http_get(path, token=None, api=API):
    req = urllib.request.Request(api + path, headers={
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "release-preflight",
    })
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as err:
        raise RulesError(f"GET {path}: HTTP {err.code} {err.reason}") from err
    except (urllib.error.URLError, OSError, ValueError) as err:
        raise RulesError(f"GET {path}: {err}") from err


def fixture_get(directory):
    def get(path):
        p = os.path.join(directory, fixture_name(path))
        try:
            with open(p, encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError) as err:
            raise RulesError(f"GET {path}: no fixture {p}: {err}") from err
    return get


def ref_pattern(pattern):
    """A ruleset ref_name pattern (fnmatch style; * stops at "/", ** does not) as a regex."""
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$")


def covers(conditions, ref):
    """Whether a ruleset's ref_name conditions include ref and do not exclude it."""
    names = (conditions or {}).get("ref_name") or {}
    include, exclude = names.get("include") or [], names.get("exclude") or []

    def hit(patterns):
        return any(p == "~ALL" or ref_pattern(p).match(ref) for p in patterns)

    return hit(include) and not hit(exclude)


def check_tag(rulesets, tag):
    """Returns (problems, evidence lines) for the tag rulesets (full objects)."""
    ref = f"refs/tags/{tag}"
    found = {}
    evidence = []
    for rs in rulesets:
        if rs.get("target") != "tag":
            continue
        line = (f"tag ruleset {rs.get('name')!r} (id {rs.get('id')}, {rs.get('source_type')} {rs.get('source')}): "
                f"enforcement {rs.get('enforcement')}, include {((rs.get('conditions') or {}).get('ref_name') or {}).get('include')}, "
                f"exclude {((rs.get('conditions') or {}).get('ref_name') or {}).get('exclude')}, "
                f"rules {[r.get('type') for r in rs.get('rules') or []]}")
        if "bypass_actors" in rs:
            line += f", bypass {[(b.get('actor_type'), b.get('actor_id'), b.get('bypass_mode')) for b in rs['bypass_actors']]}"
        evidence.append(line)
        if rs.get("enforcement") != "active":
            continue
        if not (covers(rs.get("conditions"), ref) and covers(rs.get("conditions"), WIDE_SAMPLE)):
            continue
        for r in rs.get("rules") or []:
            found.setdefault(r.get("type"), rs.get("name"))
    problems = []
    if not evidence:
        problems.append("no tag ruleset exists: create a repository ruleset with target \"tag\", enforcement "
                        "\"Active\", target refs/tags/v* (include pattern \"v*\"), and the rules \"Restrict creations\", "
                        "\"Restrict updates\" and \"Restrict deletions\", bypassed only by the release maintainers")
    else:
        for rule in TAG_RULES:
            if rule not in found:
                problems.append(f"no active tag ruleset covering refs/tags/v* (and {ref}) restricts {rule}: "
                                f"enable \"Restrict {'creations' if rule == 'creation' else rule + 's'}\" in the "
                                "tag ruleset, with enforcement \"Active\" and the include pattern \"v*\"")
    return problems, evidence


def check_branch(rules, branch):
    """Returns (problems, evidence lines) for the active rules on the branch."""
    types = {}
    for r in rules:
        types.setdefault(r.get("type"), r)
    evidence = [f"rules on {branch}: " + (", ".join(
        f"{r.get('type')} (ruleset {r.get('ruleset_source')} #{r.get('ruleset_id')})" for r in rules) or "none")]
    checks = [c.get("context") for c in
              ((types.get("required_status_checks") or {}).get("parameters") or {}).get("required_status_checks") or []]
    if checks:
        evidence.append(f"required status checks on {branch}: {', '.join(map(str, checks))}")
    settings = {
        "pull_request": "\"Require a pull request before merging\"",
        "required_status_checks": "\"Require status checks to pass\" with the required checks",
        "non_fast_forward": "\"Block force pushes\"",
        "deletion": "\"Restrict deletions\"",
    }
    problems = []
    for rule in BRANCH_RULES:
        if rule not in types:
            problems.append(f"{branch} has no active {rule} rule: enable {settings[rule]} in an active branch "
                            f"ruleset that targets {branch} (classic branch protection is not readable here)")
    if "required_status_checks" in types and not checks:
        problems.append(f"the required_status_checks rule on {branch} lists no check: add the required checks")
    return problems, evidence


def run(get, repo, tag, branch="main"):
    """Returns (problems, evidence lines)."""
    branch_rules = get(f"/repos/{repo}/rules/branches/{branch}?per_page=100")
    listed = get(f"/repos/{repo}/rulesets?targets=tag&includes_parents=true&per_page=100")
    if not isinstance(branch_rules, list) or not isinstance(listed, list):
        raise RulesError("unexpected API response (not a list)")
    full = [get(f"/repos/{repo}/rulesets/{rs['id']}?includes_parents=true")
            for rs in listed if rs.get("target", "tag") == "tag"]
    tp, te = check_tag(full, tag)
    bp, be = check_branch(branch_rules, branch)
    return tp + bp, te + be


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", required=True)
    ap.add_argument("--tag", required=True)
    ap.add_argument("--branch", default="main")
    ap.add_argument("--fixtures")
    ap.add_argument("--summary")
    ap.add_argument("--api", default=os.environ.get("GITHUB_API_URL", API))
    args = ap.parse_args(argv)
    if args.fixtures:
        get = fixture_get(args.fixtures)
    else:
        token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
        get = lambda path: http_get(path, token, args.api)  # noqa: E731
    try:
        problems, evidence = run(get, args.repo, args.tag, args.branch)
    except RulesError as err:
        print(f"release rules: FAIL: {err}", file=sys.stderr)
        return 1
    for line in evidence:
        print(f"release rules: {line}")
    for p in problems:
        if os.environ.get("GITHUB_ACTIONS") == "true":
            print(f"::error::release rules: {p}")
        else:
            print(f"release rules: FAIL: {p}", file=sys.stderr)
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as f:
            f.write(f"### Release rules ({args.repo}, {args.tag})\n\n")
            f.write("".join(f"- {line}\n" for line in evidence))
            f.write("".join(f"- **missing:** {p}\n" for p in problems) or "- all required rules are active\n")
            f.write("\n")
    if problems:
        return 1
    print("release rules: the tag ruleset and the protection of main are in place")
    return 0


if __name__ == "__main__":
    sys.exit(main())
