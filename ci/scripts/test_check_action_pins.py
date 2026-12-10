"""Tests for check_action_pins.py (issue #276, ci/README.md "Pinned actions")."""

import contextlib
import io
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from check_action_pins import check_file, check_line, default_paths, main  # noqa: E402

SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"
DIGEST = "a" * 64
ROOT = pathlib.Path(__file__).resolve().parents[2]


class CheckLineTest(unittest.TestCase):
    def test_pinned_with_version_comment_passes(self):
        for line in [
            f"      - uses: actions/checkout@{SHA} # v7.0.1",
            f"        uses: actions/deploy-pages@{SHA} # v4.0.5",
            f"    uses: org/repo/.github/workflows/x.yml@{SHA} # v1",
            f"      - uses: github/codeql-action/init@{SHA}   #   v3.2.1",
            f"      - uses: \"actions/checkout@{SHA}\" # v7.0.1",
        ]:
            self.assertIsNone(check_line(line), line)

    def test_tags_and_branches_fail(self):
        for line in [
            "      - uses: actions/checkout@v7",
            "      - uses: actions/checkout@v7.0.1 # v7.0.1",
            "      - uses: actions/checkout@main",
            f"      - uses: actions/checkout@{SHA[:12]} # v7.0.1",
            f"      - uses: actions/checkout@{SHA.upper()} # v7.0.1",
            "      - uses: 'actions/checkout@v7'",
            "      - uses: actions/checkout",
        ]:
            self.assertIsNotNone(check_line(line), line)

    def test_pinned_without_version_comment_fails(self):
        self.assertIn("version comment", check_line(f"      - uses: actions/checkout@{SHA}"))
        self.assertIn("version comment", check_line(f"      - uses: actions/checkout@{SHA} # pinned"))

    def test_local_references_pass(self):
        self.assertIsNone(check_line("    uses: ./.github/workflows/e2e.yml"))
        self.assertIsNone(check_line("      - uses: ./.github/actions/setup"))

    def test_docker_needs_digest(self):
        self.assertIsNone(check_line(f"      - uses: docker://alpine:3.20@sha256:{DIGEST}"))
        self.assertIn("digest", check_line("      - uses: docker://alpine:3.20"))

    def test_other_lines_ignored(self):
        for line in ["      - run: echo uses: actions/checkout@v7", "# uses: actions/checkout@v7",
                     "      - name: uses", ""]:
            self.assertIsNone(check_line(line), line)


class CheckFileTest(unittest.TestCase):
    def test_reports_file_and_line(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "wf.yml"
            p.write_text(f"steps:\n  - uses: actions/checkout@{SHA} # v7.0.1\n  - uses: a/b@v1\n")
            self.assertEqual(check_file(p), [f"{p}:3: not pinned to a full 40-character commit SHA: a/b@v1"])
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main([str(p)]), 1)

    def test_repository_workflows_are_pinned(self):
        paths = default_paths(ROOT)
        self.assertTrue(paths, "no workflows found")
        self.assertEqual([e for p in paths for e in check_file(p)], [])


if __name__ == "__main__":
    unittest.main()
