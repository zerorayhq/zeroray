"""Tests for release_rules.py: the release preflight reads the tag ruleset and
the protection of main (ADR-0079 amendment of 2026-12-23, issue #353, control OP-15).

Fixtures in testdata/release_rules: "unprotected-main" was recorded from the
public API on 2026-12-23; "protected" adds the rules on main.
"""

import copy
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import release_rules  # noqa: E402

REPO = "zerorayhq/zeroray"
DATA = HERE / "testdata" / "release_rules"
BRANCH = f"/repos/{REPO}/rules/branches/main?per_page=100"
LIST = f"/repos/{REPO}/rulesets?targets=tag&includes_parents=true&per_page=100"


def load(case):
    out = {}
    for p in (DATA / case).glob("*.json"):
        out[p.name] = json.loads(p.read_text(encoding="utf-8"))
    return out


class Fake:
    """The API as a dict of fixture name -> response."""

    def __init__(self, case):
        self.data = load(case)

    def __call__(self, path):
        name = release_rules.fixture_name(path)
        if name not in self.data:
            raise release_rules.RulesError(f"GET {path}: 404")
        return copy.deepcopy(self.data[name])

    def tag_ruleset(self):
        return self.data[release_rules.fixture_name(f"/repos/{REPO}/rulesets/29888129?includes_parents=true")]

    def branch_rules(self):
        return self.data[release_rules.fixture_name(BRANCH)]


class ReleaseRulesTest(unittest.TestCase):
    def test_protected_passes_ADR_0079(self):
        problems, evidence = release_rules.run(Fake("protected"), REPO, "v0.2.0-rc.1")
        self.assertEqual(problems, [])
        self.assertTrue(any("release tags" in e and "refs/tags/v*" in e for e in evidence), evidence)
        self.assertIn("required status checks on main: CI, Path ownership", evidence)

    def test_recorded_state_refuses_unprotected_main_ADR_0079(self):
        # The state of 2026-12-23: the tag ruleset is active, main has no rules.
        problems, _ = release_rules.run(Fake("unprotected-main"), REPO, "v0.2.0-rc.1")
        self.assertEqual(len(problems), 4, problems)
        for rule, setting in (("pull_request", "Require a pull request before merging"),
                              ("required_status_checks", "Require status checks to pass"),
                              ("non_fast_forward", "Block force pushes"),
                              ("deletion", "Restrict deletions")):
            self.assertTrue(any(f"main has no active {rule} rule" in p and setting in p for p in problems), rule)

    def test_each_missing_main_rule_is_named_ADR_0079(self):
        for rule in release_rules.BRANCH_RULES:
            fake = Fake("protected")
            fake.data[release_rules.fixture_name(BRANCH)] = [r for r in fake.branch_rules() if r["type"] != rule]
            problems, _ = release_rules.run(fake, REPO, "v1.0.0")
            self.assertEqual(len(problems), 1, (rule, problems))
            self.assertIn(f"no active {rule} rule", problems[0])

    def test_required_checks_must_list_a_check(self):
        fake = Fake("protected")
        for r in fake.branch_rules():
            if r["type"] == "required_status_checks":
                r["parameters"]["required_status_checks"] = []
        problems, _ = release_rules.run(fake, REPO, "v1.0.0")
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("lists no check", problems[0])

    def test_each_missing_tag_rule_is_named_ADR_0079(self):
        for rule in release_rules.TAG_RULES:
            fake = Fake("protected")
            rs = fake.tag_ruleset()
            rs["rules"] = [r for r in rs["rules"] if r["type"] != rule]
            problems, _ = release_rules.run(fake, REPO, "v1.0.0")
            self.assertEqual(len(problems), 1, (rule, problems))
            self.assertIn(f"restricts {rule}", problems[0])

    def test_tag_ruleset_must_be_active_and_cover_all_v_tags_ADR_0079(self):
        for change in ({"enforcement": "evaluate"}, {"enforcement": "disabled"},
                       {"conditions": {"ref_name": {"include": ["refs/tags/v0.*"], "exclude": []}}},
                       {"conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": ["refs/tags/v1.*"]}}},
                       {"conditions": {"ref_name": {"include": ["refs/heads/main"], "exclude": []}}}):
            fake = Fake("protected")
            fake.tag_ruleset().update(change)
            problems, _ = release_rules.run(fake, REPO, "v1.0.0")
            self.assertEqual(len(problems), 3, (change, problems))
        for include in (["~ALL"], ["refs/tags/**"], ["refs/tags/v*"]):
            fake = Fake("protected")
            fake.tag_ruleset()["conditions"]["ref_name"]["include"] = include
            problems, _ = release_rules.run(fake, REPO, "v1.0.0")
            self.assertEqual(problems, [], include)

    def test_no_tag_ruleset_ADR_0079(self):
        fake = Fake("protected")
        fake.data[release_rules.fixture_name(LIST)] = []
        problems, _ = release_rules.run(fake, REPO, "v1.0.0")
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("no tag ruleset exists", problems[0])

    def test_branch_rulesets_in_the_list_are_ignored(self):
        fake = Fake("protected")
        fake.data[release_rules.fixture_name(LIST)].append({"id": 1, "target": "branch"})
        problems, _ = release_rules.run(fake, REPO, "v1.0.0")
        self.assertEqual(problems, [])

    def test_ref_pattern(self):
        rx = release_rules.ref_pattern
        self.assertTrue(rx("refs/tags/v*").match("refs/tags/v1.0.0-rc.1"))
        self.assertFalse(rx("refs/tags/v*").match("refs/tags/x1"))
        self.assertFalse(rx("refs/tags/v*").match("refs/tags/v1/x"))
        self.assertTrue(rx("refs/tags/**").match("refs/tags/v1/x"))
        self.assertFalse(rx("refs/tags/v1.0.0").match("refs/tags/v1x0x0"))

    def test_cli_fixtures_and_summary(self):
        with tempfile.TemporaryDirectory() as d:
            summary = os.path.join(d, "summary.md")
            for case, rc in (("protected", 0), ("unprotected-main", 1)):
                out, err = io.StringIO(), io.StringIO()
                env = os.environ.pop("GITHUB_ACTIONS", None)
                try:
                    with redirect_stdout(out), redirect_stderr(err):
                        got = release_rules.main(["--repo", REPO, "--tag", "v1.0.0", "--fixtures", str(DATA / case),
                                                  "--summary", summary])
                finally:
                    if env is not None:
                        os.environ["GITHUB_ACTIONS"] = env
                self.assertEqual(got, rc, err.getvalue())
            text = pathlib.Path(summary).read_text(encoding="utf-8")
            self.assertIn("all required rules are active", text)
            self.assertIn("**missing:** main has no active pull_request rule", text)
            self.assertIn("release rules: FAIL: main has no active deletion rule", err.getvalue())

    def test_api_error_fails(self):
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as d, redirect_stdout(out), redirect_stderr(err):
            rc = release_rules.main(["--repo", REPO, "--tag", "v1.0.0", "--fixtures", d])
        self.assertEqual(rc, 1)
        self.assertIn("release rules: FAIL: GET ", err.getvalue())

    def test_release_workflow_runs_the_check_in_preflight(self):
        wf = (HERE.parents[1] / ".github/workflows/release.yml").read_text(encoding="utf-8")
        pre = wf[wf.index("  preflight:"):wf.index("  tour-gate:")]
        self.assertIn('ci/scripts/release_rules.py --repo "$GITHUB_REPOSITORY" --tag "$GITHUB_REF_NAME"', pre)
        self.assertIn("contents: read", pre)


if __name__ == "__main__":
    unittest.main()
