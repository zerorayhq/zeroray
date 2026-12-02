#!/usr/bin/env python3
"""Runs `go test -json`, keeps the full event stream in a file and prints a
readable log (NFR-QA-01, ci/README.md).

    go_test_json.py OUT.json -- go test -race -count=1 ./...

The command gets -json added after "test". The file is the input of the
traceability report (test/e2e/cmd/tracereport -go-json). The log shows what
plain `go test` shows: one line per package, build errors, and the full
output of every failed test. The exit status is the one of go test.
"""

import json
import subprocess
import sys


def main(argv):
    if len(argv) < 4 or argv[1] != "--" or "test" not in argv[2:]:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    out, cmd = argv[0], argv[2:]
    i = cmd.index("test")
    cmd = cmd[: i + 1] + ["-json"] + cmd[i + 1 :]
    pending = {}  # (package, test) -> output lines
    with open(out, "w", encoding="utf-8") as f, subprocess.Popen(
        cmd, stdout=subprocess.PIPE, text=True, encoding="utf-8", errors="replace"
    ) as p:
        for line in p.stdout:
            f.write(line)
            try:
                ev = json.loads(line)
            except ValueError:
                # Build failures and other non-JSON lines go to the log as is.
                sys.stdout.write(line)
                continue
            key = (ev.get("Package", ""), ev.get("Test"))
            action = ev.get("Action")
            if key[1] is None:
                if action == "output":
                    text = ev.get("Output", "")
                    # Package results and package-level failures, not the
                    # per-package PASS/FAIL marker that precedes "ok"/"FAIL".
                    if text.strip() not in ("PASS", ""):
                        sys.stdout.write(text)
                continue
            if action == "output":
                pending.setdefault(key, []).append(ev.get("Output", ""))
            elif action == "fail":
                sys.stdout.write("".join(pending.pop(key, [])))
            elif action in ("pass", "skip"):
                pending.pop(key, None)
            sys.stdout.flush()
        status = p.wait()
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
