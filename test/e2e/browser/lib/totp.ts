// RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30 seconds) and the secret file shared
// with the Go harness (test/e2e/harness/totp.go): "username=SECRET" lines.
import { createHmac } from 'node:crypto';
import { chmodSync, existsSync, readFileSync, writeFileSync } from 'node:fs';

function base32Decode(input: string): Buffer {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = input.toUpperCase().replace(/[\s=]/g, '');
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) throw new Error('TOTP secret is not base32');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/**
 * The TOTP setup form of the identity provider (Keycloak) holds the raw
 * secret, whose UTF-8 bytes are the HMAC key; the file stores its base32 form.
 */
export function secretFromSetupForm(raw: string): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of Buffer.from(raw, 'utf8')) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}

export function totp(secret: string, now = Date.now()): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(now / 1000 / 30)));
  const sum = createHmac('sha1', base32Decode(secret)).update(counter).digest();
  const off = sum[sum.length - 1] & 0x0f;
  const code = (sum.readUInt32BE(off) & 0x7fffffff) % 1_000_000;
  return code.toString().padStart(6, '0');
}

export class TotpFile {
  private secrets = new Map<string, string>();
  private lastUsed = new Map<string, string>();

  constructor(private readonly path: string) {
    if (existsSync(path)) {
      for (const line of readFileSync(path, 'utf8').split('\n')) {
        const t = line.trim();
        if (!t || t.startsWith('#')) continue;
        const i = t.indexOf('=');
        if (i > 0) this.secrets.set(t.slice(0, i), t.slice(i + 1));
      }
    }
  }

  secret(user: string): string | undefined {
    return this.secrets.get(user);
  }

  put(user: string, secret: string): void {
    this.secrets.set(user, secret);
    const lines = ['# TOTP secrets enrolled by the ZeroRay end-to-end harness. Test users only.'];
    for (const [u, s] of this.secrets) lines.push(`${u}=${s}`);
    writeFileSync(this.path, lines.join('\n') + '\n', { mode: 0o600 });
    chmodSync(this.path, 0o600); // writeFileSync keeps the mode of an existing file
  }

  /** A code not used before by this process; waits for the next period if needed. */
  async freshCode(user: string, secret: string): Promise<string> {
    for (let i = 0; i < 3; i++) {
      const code = totp(secret);
      if (this.lastUsed.get(user) !== code) {
        this.lastUsed.set(user, code);
        return code;
      }
      await new Promise((r) => setTimeout(r, (30 - (Math.floor(Date.now() / 1000) % 30)) * 1000 + 200));
    }
    throw new Error('no fresh TOTP code');
  }
}
