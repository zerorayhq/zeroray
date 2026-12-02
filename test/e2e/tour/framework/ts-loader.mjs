// Module hooks for the sign-in child process: the framework imports its
// TypeScript modules without an extension, as the Playwright loader allows;
// try "<specifier>.ts" when the plain one is missing. Node 26 dropped
// --experimental-transform-types and only strips types, which rejects
// parameter properties and enums, so .ts files are transpiled here with the
// TypeScript compiler of the tour's dependencies.
import { register } from 'node:module';

register(
  'data:text/javascript,' +
    encodeURIComponent(`
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
const ts = createRequire(${JSON.stringify(import.meta.url)})('typescript');
export async function resolve(specifier, context, next) {
  try {
    return await next(specifier, context);
  } catch (err) {
    if ((specifier.startsWith('.') || specifier.startsWith('/')) && !specifier.endsWith('.ts')) {
      return next(specifier + '.ts', context);
    }
    throw err;
  }
}
export async function load(url, context, next) {
  if (!url.startsWith('file:') || !url.endsWith('.ts')) return next(url, context);
  const file = fileURLToPath(url);
  const out = ts.transpileModule(await readFile(file, 'utf8'), {
    fileName: file,
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext },
  });
  return { format: 'module', source: out.outputText, shortCircuit: true };
}`),
  import.meta.url,
);
