// Child process of signIn() (idp.ts): reads the options as JSON on stdin,
// signs in, and writes {result} or {error} to the file named by argv[2].
// Runs outside the Playwright test worker so that nothing typed here is
// recorded in a test trace.
import { writeFileSync } from 'node:fs';
import { signInHere, type SignInOptions } from './idp';
import { mask } from './secrets';

const out = process.argv[2]!;
let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (d: string) => (input += d));
process.stdin.on('end', () => {
  const opts = JSON.parse(input) as SignInOptions;
  const hide = { accounts: { x: opts.account } };
  signInHere(opts)
    .then((result) => writeFileSync(out, JSON.stringify({ result }), { mode: 0o600 }))
    .catch((err: unknown) => {
      const message = err instanceof Error ? err.message : String(err);
      writeFileSync(out, JSON.stringify({ error: mask(message, hide) }), { mode: 0o600 });
    })
    .finally(() => process.exit(0));
});
