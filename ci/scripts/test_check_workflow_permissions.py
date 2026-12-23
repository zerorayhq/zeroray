"""Tests for check_workflow_permissions.py (control OP-14, issue #353, ADR-0079)."""

import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check_workflow_permissions as cwp  # noqa: E402

ROOT = HERE.parents[1]


def wf(top, jobs):
    """A workflow text with the given workflow-level and per-job permission lines."""
    out = ["name: t", "on:", "  push:", ""]
    if top is not None:
        out += top
    out.append("jobs:")
    for job, perms in jobs.items():
        out += [f"  {job}:", "    runs-on: ubuntu-24.04"]
        out += perms or []
        out += ["    steps:", "      - run: echo", "        env:", "          permissions: write-all"]
    return "\n".join(out) + "\n"


class WorkflowPermissionsTest(unittest.TestCase):
    def test_repository_workflows_pass_OP_14(self):
        paths = cwp.default_paths(ROOT)
        self.assertGreaterEqual(len(paths), 7)
        errors = []
        for p in paths:
            errors += cwp.check_text(p.read_text(encoding="utf-8"), p.name)
        self.assertEqual(errors, [])

    def test_parser_agrees_with_yaml_on_repository_workflows(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed")
        for p in cwp.default_paths(ROOT):
            text = p.read_text(encoding="utf-8")
            doc = yaml.safe_load(text)
            top, jobs = cwp.permissions(text, p.name)

            def norm(v):
                if v is None:
                    return None
                if isinstance(v, str):
                    return cwp.parse_value(v, p.name)
                return {k: str(x) for k, x in v.items()}

            self.assertEqual(top, norm(doc.get("permissions")), p.name)
            self.assertEqual(set(jobs), set(doc["jobs"]), p.name)
            for job, body in doc["jobs"].items():
                self.assertEqual(jobs[job], norm(body.get("permissions")), f"{p.name} {job}")

    def test_unlisted_job_with_write_fails_OP_14(self):
        for scope in ("contents", "packages", "id-token"):
            text = wf(["permissions:", "  contents: read"], {"build": ["    permissions:", f"      {scope}: write"]})
            errors = cwp.check_text(text, "ci.yml")
            self.assertEqual(len(errors), 1, errors)
            self.assertIn(f"job build holds {scope}: write", errors[0])

    def test_workflow_level_grant_fails_and_is_inherited_OP_14(self):
        text = wf(["permissions:", "  packages: write  # comment"], {"a": None, "b": ["    permissions: {}"]})
        errors = cwp.check_text(text, "ci.yml")
        self.assertEqual(len(errors), 2, errors)
        self.assertIn("workflow-level permissions grant packages: write", errors[0])
        self.assertIn("job a inherits from the workflow-level permissions packages: write", errors[1])

    def test_write_all_and_flow_mappings_OP_14(self):
        self.assertTrue(cwp.check_text(wf(["permissions: write-all"], {"a": ["    permissions: read-all"]}), "x.yml"))
        errors = cwp.check_text(wf(["permissions: {}"], {"a": ["    permissions: { contents: write, pages: write }"]}), "x.yml")
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("contents: write", errors[0])
        self.assertEqual(cwp.check_text(wf(["permissions: read-all"], {"a": ["    permissions:", "      pages: write"]}), "x.yml"), [])

    def test_allow_list_is_per_job_OP_14(self):
        ok = wf(["permissions:", "  contents: read"], {"release": ["    permissions:", "      contents: write",
                                                                   "      packages: write", "      id-token: write"]})
        self.assertEqual(cwp.check_text(ok, "release.yml"), [])
        bad = wf(["permissions:", "  contents: read"], {"preflight": ["    permissions:", "      id-token: write"]})
        self.assertEqual(len(cwp.check_text(bad, "release.yml")), 1)
        self.assertEqual(len(cwp.check_text(ok, "ci.yml")), 1)

    def test_missing_permissions_everywhere_fails(self):
        errors = cwp.check_text(wf(None, {"a": None}), "x.yml")
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("declare them", errors[0])

    def test_unreadable_block_fails_closed(self):
        errors = cwp.check_text(wf(["permissions:", "  - contents"], {"a": None}), "x.yml")
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("cannot read", errors[0])
        errors = cwp.check_text(wf(["permissions: ${{ fromJSON('{}') }}"], {"a": None}), "x.yml")
        self.assertIn("cannot read", errors[0])


class ReleaseWorkflowTest(unittest.TestCase):
    """The release runs only from a pushed tag (ADR-0079 amendment of 2026-12-23, issue #353)."""

    def setUp(self):
        self.wf = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")

    def test_no_tag_is_created_or_pushed_ADR_0079(self):
        code = "\n".join(l for l in self.wf.splitlines() if not l.lstrip().startswith("#"))
        for word in ("git tag", "git push", "inputs.tag", "refs/heads/main", "REVISION"):
            self.assertNotIn(word, code, word)

    def test_triggers_and_ref_checks_ADR_0079(self):
        on = self.wf[self.wf.index("\non:\n"):self.wf.index("\npermissions:\n")]
        self.assertIn('tags: ["v*"]', on)
        self.assertIn("workflow_dispatch:", on)
        self.assertNotIn("inputs:", on)
        self.assertIn('[ "$GITHUB_REF_TYPE" = tag ] && [ "$GITHUB_REF" = "refs/tags/$GITHUB_REF_NAME" ]', self.wf)
        self.assertIn("if: startsWith(github.ref, 'refs/tags/v')", self.wf)


if __name__ == "__main__":
    unittest.main()
