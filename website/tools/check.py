#!/usr/bin/env python3
"""Checks the website: local links and assets resolve, no third-party requests, no tracking."""
import pathlib
import re
import sys
from html.parser import HTMLParser

ROOT = pathlib.Path(__file__).resolve().parent.parent
# Resources a page loads (as opposed to links a visitor follows) must be local.
LOADS = {("script", "src"), ("link", "href"), ("img", "src"), ("source", "src"), ("video", "poster")}


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.refs, self.ids = [], set()

    def handle_starttag(self, tag, attrs):
        if tag == "link" and dict(attrs).get("rel") in ("canonical", "alternate"):
            return
        for name, value in attrs:
            if name == "id" and value:
                self.ids.add(value)
            if name in ("href", "src", "poster") and value:
                self.refs.append((tag, name, value))


def main():
    errors = []
    pages = {p: Page() for p in ROOT.glob("**/*.html")}
    for path, page in pages.items():
        page.feed(path.read_text(encoding="utf-8"))
    for path, page in pages.items():
        rel = path.relative_to(ROOT)
        for tag, attr, ref in page.refs:
            external = re.match(r"^[a-z]+:", ref)
            if external:
                if (tag, attr) in LOADS and not ref.startswith("data:"):
                    errors.append(f"{rel}: loads a third-party resource {ref}")
                continue
            target, _, frag = ref.partition("#")
            target = target.split("?")[0]
            if not target:
                dest = path
            elif target.startswith("/"):
                dest = ROOT / target.lstrip("/")
            else:
                dest = (path.parent / target).resolve()
            if dest.is_dir():
                dest = dest / "index.html"
            if not dest.exists():
                errors.append(f"{rel}: broken link {ref}")
            elif frag and dest in pages and frag not in pages[dest].ids:
                errors.append(f"{rel}: missing anchor {ref}")
    for path in ROOT.glob("**/*"):
        if path.suffix in (".html", ".js", ".css") and path.name != "check.py":
            text = path.read_text(encoding="utf-8")
            if re.search(r"document\.cookie|google-analytics|googletagmanager|fonts\.googleapis", text):
                errors.append(f"{path.relative_to(ROOT)}: tracking, cookies or external fonts")
    for e in errors:
        print(e)
    print(f"{len(pages)} pages checked, {len(errors)} problems")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
