#!/usr/bin/env python3
"""Copy workstream sections and conventions from the specification into the agent definitions.

Run from the repository root after every change to docs/spec/zeroray-specification.md:

    python3 tools/sync-agents.py
"""
import pathlib
import re
import sys

SPEC = pathlib.Path("docs/spec/zeroray-specification.md")
AGENTS = pathlib.Path(".claude/agents")

spec = SPEC.read_text()
workstreams = {
    int(m.group(1)): m.group(2).strip()
    for m in re.finditer(r"^### WS(\d+) [^\n]+\n(.*?)(?=^### WS|^## )", spec, re.S | re.M)
}
conventions = re.search(r"\*\*Conventions\*\*\n\n(.*?)(?=^## )", spec, re.S | re.M).group(1).strip()

changed = 0
for path in sorted(AGENTS.glob("*.md")):
    text = original = path.read_text()
    m = re.search(r"workstream \*\*WS(\d+) ", text)
    if m:
        body = workstreams[int(m.group(1))]
        text = re.sub(
            r"(## Workstream definition[^\n]*\n\n).*?(\n\n## Ground rules)",
            lambda r: r.group(1) + body + r.group(2),
            text,
            flags=re.S,
        )
    if "\n## Conventions\n" in text:
        text = text[: text.index("\n## Conventions\n")] + "\n## Conventions\n\n" + conventions + "\n"
    if text != original:
        path.write_text(text)
        changed += 1
print(f"{changed} agent definition(s) updated", file=sys.stderr)
