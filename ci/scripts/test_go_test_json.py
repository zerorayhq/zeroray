"""Tests for go_test_json.py, the go test -json wrapper of make test (NFR-QA-01)."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "go_test_json.py")

# Stands in for "go test -json": prints the events given in EVENTS and exits
# with STATUS, after checking that -json was added right after "test".
FAKE = r'''
import json, os, sys
assert sys.argv[1:3] == ["test", "-json"], sys.argv
for ev in json.loads(os.environ["EVENTS"]):
    print(ev if isinstance(ev, str) else json.dumps(ev))
sys.exit(int(os.environ["STATUS"]))
'''


def ev(action, test=None, output=None):
    e = {"Action": action, "Package": "x/a"}
    if test:
        e["Test"] = test
    if output is not None:
        e["Output"] = output
    return e


class GoTestJSONTest(unittest.TestCase):
    def run_script(self, events, status):
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "fake.py")
            with open(fake, "w") as f:
                f.write(FAKE)
            out = os.path.join(d, "out.json")
            env = dict(os.environ, EVENTS=json.dumps(events), STATUS=str(status))
            p = subprocess.run([sys.executable, SCRIPT, out, "--", sys.executable, fake, "test", "./..."],
                               env=env, capture_output=True, text=True)
            with open(out) as f:
                kept = f.read().splitlines()
        return p.returncode, p.stdout, kept

    def test_failed_test_output_and_status(self):
        events = [
            ev("run", "TestOK"), ev("output", "TestOK", "=== RUN   TestOK\n"), ev("pass", "TestOK"),
            ev("run", "TestBad"), ev("output", "TestBad", "    a_test.go:4: boom\n"), ev("fail", "TestBad"),
            ev("output", None, "FAIL\tx/a\t0.01s\n"), ev("fail"),
        ]
        code, log, kept = self.run_script(events, 1)
        self.assertEqual(code, 1)
        self.assertIn("a_test.go:4: boom", log)
        self.assertIn("FAIL\tx/a", log)
        self.assertNotIn("=== RUN   TestOK", log)
        self.assertEqual(len(kept), len(events))

    def test_build_errors_pass_through(self):
        code, log, _ = self.run_script(["# x/a", "a.go:1: syntax error"], 2)
        self.assertEqual(code, 2)
        self.assertIn("a.go:1: syntax error", log)

    def test_passing_run_prints_package_lines_only(self):
        events = [ev("output", "TestOK", "noise\n"), ev("pass", "TestOK"),
                  ev("output", None, "PASS\n"), ev("output", None, "ok  \tx/a\t0.01s\n"), ev("pass")]
        code, log, _ = self.run_script(events, 0)
        self.assertEqual(code, 0)
        self.assertEqual(log, "ok  \tx/a\t0.01s\n")


if __name__ == "__main__":
    unittest.main()
