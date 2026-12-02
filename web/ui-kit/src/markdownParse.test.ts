// The help Markdown subset is parsed into a tree, never HTML, so help pages
// render under the strict CSP with Trusted Types (FR-ADM-01, FR-UI-01).
import { test } from "node:test";
import assert from "node:assert/strict";
import { parseInline, parseMarkdown, safeHref } from "./markdownParse.ts";

test("headings, paragraphs, lists and code blocks (FR-ADM-01)", () => {
  const blocks = parseMarkdown("# Title\n\nText with **bold**.\n\n- one\n- two\n\n1. first\n\n```\ncode\n```\n");
  assert.deepEqual(
    blocks.map((b) => b.type),
    ["heading", "paragraph", "list", "list", "code"],
  );
  assert.equal(blocks[2]?.type === "list" && blocks[2].items.length, 2);
  assert.equal(blocks[3]?.type === "list" && blocks[3].ordered, true);
});

test("raw HTML stays text and unsafe links are dropped", () => {
  const inline = parseInline('<img src=x onerror="alert(1)"> [x](javascript:alert(1)) [ok](/policies)');
  assert.ok(inline.every((n) => n.type !== "link" || n.href === "/policies"));
  assert.ok(inline.some((n) => n.type === "text" && n.text.includes("<img")));
  assert.equal(safeHref("javascript:alert(1)"), null);
  assert.equal(safeHref("https://example.org/x"), "https://example.org/x");
  assert.equal(safeHref("/settings"), "/settings");
});
