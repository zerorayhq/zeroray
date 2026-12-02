// Fails when a .tsx file contains user-visible text that does not come from
// the i18n catalog (FR-UI-01): JSX text with letters, string literals in JSX
// expressions, and literal values of text attributes.
//
//   node scripts/check-strings.mjs <dir>...
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";

const textAttributes = new Set(["aria-label", "aria-description", "aria-placeholder", "aria-roledescription", "title", "placeholder", "alt", "label"]);
const letters = /\p{L}/u;

function files(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) out.push(...files(path));
    else if (path.endsWith(".tsx")) out.push(path);
  }
  return out;
}

export function check(path, source) {
  const sf = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const problems = [];
  const report = (node, what) => {
    const { line, character } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
    problems.push(`${path}:${line + 1}:${character + 1}: ${what}: ${JSON.stringify(node.getText(sf).trim().slice(0, 60))}`);
  };
  const visit = (node) => {
    if (ts.isJsxText(node) && letters.test(node.getText(sf))) {
      report(node, "literal JSX text");
    } else if (ts.isJsxExpression(node) && node.expression && ts.isJsxElement(node.parent) && isLiteral(node.expression)) {
      report(node, "literal string in JSX");
    } else if (ts.isJsxAttribute(node) && textAttributes.has(node.name.getText(sf)) && node.initializer) {
      const init = node.initializer;
      const value = ts.isJsxExpression(init) ? init.expression : init;
      if (value && isLiteral(value)) report(node, `literal ${node.name.getText(sf)}`);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return problems;
}

function isLiteral(node) {
  return (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) && letters.test(node.text);
}

const dirs = process.argv.slice(2);
if (dirs.length > 0) {
  const problems = dirs.flatMap(files).flatMap((path) => check(path, readFileSync(path, "utf8")));
  if (problems.length > 0) {
    console.error("Visible strings must come from the i18n catalog (src/i18n, FR-UI-01):");
    for (const p of problems) console.error(`  ${p}`);
    process.exit(1);
  }
  console.log("check-strings: no literal visible strings");
}
