// On-screen keyboard layouts for touch devices (specification 5.6, WS6):
// English (US) and German, matching the two UI languages (FR-UI-01). The
// layouts are built here from row tables in the format that
// Guacamole.OnScreenKeyboard expects, so they can be checked under
// `node --test` without a DOM.

export type OnScreenKeyboardLayoutId = "en-us" | "de-de";

export interface OskKey {
  title: string;
  keysym: number;
  modifier?: string;
  requires?: string[];
}

export interface OskLayout {
  language: string;
  type: string;
  width: number;
  keys: Record<string, OskKey[]>;
  layout: (string | number)[][];
  keyWidths: Record<string, number>;
}

/** X11 keysym for a printable character: Latin-1 maps directly, the rest uses the Unicode range. */
export function keysymFor(ch: string): number {
  const cp = ch.codePointAt(0)!;
  if ((cp >= 0x20 && cp <= 0x7e) || (cp >= 0xa0 && cp <= 0xff)) return cp;
  return 0x01000000 | cp;
}

// A printable key: base character, shifted character, optional AltGr character.
type CharKey = [base: string, shifted: string, altgr?: string];
// A special key: its name in the layout and width in key units.
type SpecialRef = { special: string; width: number };
type RowItem = CharKey | SpecialRef;

interface SpecialKey {
  title: string;
  keysym: number;
  modifier?: string;
}

const sp = (special: string, width: number): SpecialRef => ({ special, width });

// Key titles use symbols where a word would need translating; the German
// layout uses the labels printed on German keyboards.
function specials(lang: OnScreenKeyboardLayoutId): Record<string, SpecialKey> {
  const de = lang === "de-de";
  return {
    esc: { title: "Esc", keysym: 0xff1b },
    tab: { title: "⇥", keysym: 0xff09 },
    back: { title: "⌫", keysym: 0xff08 },
    enter: { title: "⏎", keysym: 0xff0d },
    "shift-l": { title: "⇧", keysym: 0xffe1, modifier: "shift" },
    "shift-r": { title: "⇧", keysym: 0xffe2, modifier: "shift" },
    ctrl: { title: de ? "Strg" : "Ctrl", keysym: 0xffe3, modifier: "control" },
    alt: { title: "Alt", keysym: 0xffe9, modifier: "alt" },
    altgr: { title: "Alt Gr", keysym: 0xfe03, modifier: "altgr" },
    space: { title: " ", keysym: 0x20 },
    del: { title: de ? "Entf" : "Del", keysym: 0xffff },
    left: { title: "←", keysym: 0xff51 },
    up: { title: "↑", keysym: 0xff52 },
    down: { title: "↓", keysym: 0xff54 },
    right: { title: "→", keysym: 0xff53 },
  };
}

const enUS: RowItem[][] = [
  [["`", "~"], ["1", "!"], ["2", "@"], ["3", "#"], ["4", "$"], ["5", "%"], ["6", "^"], ["7", "&"], ["8", "*"], ["9", "("], ["0", ")"], ["-", "_"], ["=", "+"], sp("back", 2)],
  [sp("tab", 1.5), ["q", "Q"], ["w", "W"], ["e", "E"], ["r", "R"], ["t", "T"], ["y", "Y"], ["u", "U"], ["i", "I"], ["o", "O"], ["p", "P"], ["[", "{"], ["]", "}"], sp("backslash", 1.5)],
  [sp("esc", 1.75), ["a", "A"], ["s", "S"], ["d", "D"], ["f", "F"], ["g", "G"], ["h", "H"], ["j", "J"], ["k", "K"], ["l", "L"], [";", ":"], ["'", '"'], sp("enter", 2.25)],
  [sp("shift-l", 2.25), ["z", "Z"], ["x", "X"], ["c", "C"], ["v", "V"], ["b", "B"], ["n", "N"], ["m", "M"], [",", "<"], [".", ">"], ["/", "?"], sp("shift-r", 2.75)],
  [sp("ctrl", 1.5), sp("alt", 1.5), sp("space", 7), sp("del", 1), sp("left", 1), sp("up", 1), sp("down", 1), sp("right", 1)],
];

const deDE: RowItem[][] = [
  [["^", "°"], ["1", "!"], ["2", '"', "²"], ["3", "§", "³"], ["4", "$"], ["5", "%"], ["6", "&"], ["7", "/", "{"], ["8", "(", "["], ["9", ")", "]"], ["0", "=", "}"], ["ß", "?", "\\"], ["´", "`"], sp("back", 2)],
  [sp("tab", 1.5), ["q", "Q", "@"], ["w", "W"], ["e", "E", "€"], ["r", "R"], ["t", "T"], ["z", "Z"], ["u", "U"], ["i", "I"], ["o", "O"], ["p", "P"], ["ü", "Ü"], ["+", "*", "~"], sp("hash", 1.5)],
  [sp("esc", 1.75), ["a", "A"], ["s", "S"], ["d", "D"], ["f", "F"], ["g", "G"], ["h", "H"], ["j", "J"], ["k", "K"], ["l", "L"], ["ö", "Ö"], ["ä", "Ä"], sp("enter", 2.25)],
  [sp("shift-l", 1.25), ["<", ">", "|"], ["y", "Y"], ["x", "X"], ["c", "C"], ["v", "V"], ["b", "B"], ["n", "N"], ["m", "M", "µ"], [",", ";"], [".", ":"], ["-", "_"], sp("shift-r", 2.75)],
  [sp("ctrl", 1.5), sp("alt", 1.5), sp("space", 6), sp("altgr", 1), sp("del", 1), sp("left", 1), sp("up", 1), sp("down", 1), sp("right", 1)],
];

// Character keys that need a wider cap get a SpecialRef-style width through
// these names: the US backslash key and the German hash key.
const wideChars: Record<string, CharKey> = {
  backslash: ["\\", "|"],
  hash: ["#", "'"],
};

function charCaps(k: CharKey): OskKey[] {
  const caps: OskKey[] = [
    { title: k[0], keysym: keysymFor(k[0]) },
    { title: k[1], keysym: keysymFor(k[1]), requires: ["shift"] },
  ];
  if (k[2]) caps.push({ title: k[2], keysym: keysymFor(k[2]), requires: ["altgr"] });
  return caps;
}

/** Builds the layout object for Guacamole.OnScreenKeyboard. */
export function buildLayout(id: OnScreenKeyboardLayoutId): OskLayout {
  const rows = id === "de-de" ? deDE : enUS;
  const named = specials(id);
  const keys: Record<string, OskKey[]> = {};
  const keyWidths: Record<string, number> = {};
  const layout: (string | number)[][] = [];
  let width = 0;
  rows.forEach((row, r) => {
    const names: string[] = [];
    let rowWidth = 0;
    row.forEach((item, c) => {
      if (Array.isArray(item)) {
        // Generated names avoid one-character names, which the library
        // would turn into code point class names.
        const name = `k${r}${String.fromCharCode(97 + c)}`;
        keys[name] = charCaps(item);
        names.push(name);
        rowWidth += 1;
        return;
      }
      const name = item.special;
      if (wideChars[name]) keys[name] = charCaps(wideChars[name]!);
      else {
        const s = named[name];
        if (!s) throw new Error(`osk: unknown key ${name}`);
        keys[name] = [{ title: s.title, keysym: s.keysym, ...(s.modifier ? { modifier: s.modifier } : {}) }];
      }
      if (item.width !== 1) keyWidths[name] = item.width;
      names.push(name);
      rowWidth += item.width;
    });
    width = Math.max(width, rowWidth);
    layout.push(names);
  });
  return { language: id, type: id === "de-de" ? "qwertz" : "qwerty", width, keys, layout, keyWidths };
}
