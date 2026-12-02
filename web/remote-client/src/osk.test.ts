import { test } from "node:test";
import assert from "node:assert/strict";
import { buildLayout, keysymFor, type OnScreenKeyboardLayoutId } from "./osk.ts";

test("keysyms follow the X11 Latin-1 and Unicode rules FR-ACC-03", () => {
  assert.equal(keysymFor("a"), 0x61);
  assert.equal(keysymFor("ä"), 0xe4);
  assert.equal(keysymFor("€"), 0x010020ac);
});

for (const id of ["en-us", "de-de"] as OnScreenKeyboardLayoutId[]) {
  test(`on-screen keyboard layout ${id} is complete FR-ACC-03`, () => {
    const l = buildLayout(id);
    assert.equal(l.layout.length, 5);
    for (const row of l.layout) {
      let w = 0;
      for (const name of row) {
        assert.equal(typeof name, "string");
        const caps = l.keys[name as string];
        assert.ok(caps && caps.length > 0, `missing key ${name}`);
        for (const c of caps) {
          assert.ok(c.title.length > 0, `empty title on ${name}`);
          assert.ok(Number.isInteger(c.keysym) && c.keysym > 0, `bad keysym on ${name}`);
        }
        assert.ok((name as string).length > 1, "one-character key names are reserved by the library");
        w += l.keyWidths[name as string] ?? 1;
      }
      assert.equal(w, l.width, `row width in ${id}`);
    }
    // Shift and the letters: every printable key has a shifted cap.
    const shifted = Object.values(l.keys).filter((caps) => caps.some((c) => c.requires?.includes("shift")));
    assert.ok(shifted.length >= 46);
    const mods = new Set(Object.values(l.keys).flat().map((c) => c.modifier).filter(Boolean));
    assert.ok(mods.has("shift") && mods.has("control") && mods.has("alt"));
  });
}

test("German layout reaches AltGr characters FR-ACC-03", () => {
  const l = buildLayout("de-de");
  const altgr = Object.values(l.keys).flat().filter((c) => c.requires?.includes("altgr")).map((c) => c.title);
  for (const ch of ["@", "€", "{", "[", "]", "}", "\\", "~", "|"]) assert.ok(altgr.includes(ch), `missing ${ch}`);
});
