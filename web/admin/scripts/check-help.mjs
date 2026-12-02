// Fails when a help page listed in src/help.ts is missing or empty in any
// shipped language, or when a help file belongs to no page (FR-UI-01,
// section 5.8, ADR-0057).
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const source = readFileSync(`${root}src/help.ts`, "utf8");
const list = source.match(/helpKeys = \[([\s\S]*?)\] as const/);
if (!list) {
  console.error("check-help: helpKeys not found in src/help.ts");
  process.exit(1);
}
const keys = [...list[1].matchAll(/"([a-z-]+)"/g)].map((m) => m[1]);
const problems = [];
const languages = ["en", "de", "it", "ru", "bg", "cs", "ro-MD"];
for (const lang of languages) {
  for (const key of keys) {
    const path = `${root}help/${lang}/${key}.md`;
    if (!existsSync(path)) problems.push(`help/${lang}/${key}.md is missing`);
    else if (readFileSync(path, "utf8").trim() === "") problems.push(`help/${lang}/${key}.md is empty`);
  }
  for (const file of readdirSync(`${root}help/${lang}`)) {
    if (!keys.includes(file.replace(/\.md$/, ""))) problems.push(`help/${lang}/${file} belongs to no page in src/help.ts`);
  }
}
if (problems.length > 0) {
  console.error(`Help content must exist in ${languages.join(", ")} for every page (FR-UI-01):`);
  for (const p of problems) console.error(`  ${p}`);
  process.exit(1);
}
console.log(`check-help: ${keys.length} pages with help in ${languages.join(", ")}`);
