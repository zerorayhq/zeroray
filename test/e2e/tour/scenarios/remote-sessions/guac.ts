// IF-7 wire format for the features that act as a modified client on the
// session's own channel (api/spec/remote-channel.md section 2): Guacamole
// instructions as text, element lengths in Unicode code points. Pure
// functions without Playwright, so that the unit tests can load them
// (unit/guac.test.ts).

export interface Instruction {
  opcode: string;
  args: string[];
}

function element(value: string): string {
  let n = 0;
  for (const _ of value) n++;
  return `${n}.${value}`;
}

/** Encodes one instruction. */
export function encode(opcode: string, ...args: (string | number)[]): string {
  let out = element(opcode);
  for (const a of args) out += ',' + element(String(a));
  return out + ';';
}

/**
 * Parses a WebSocket message holding one or more complete instructions. It
 * walks the string once without copying it into an array, because drawing
 * messages of a remote session are large.
 */
export function parse(message: string): Instruction[] {
  const out: Instruction[] = [];
  let elems: string[] = [];
  let i = 0;
  while (i < message.length) {
    let len = 0;
    let digits = 0;
    while (i < message.length && message.charCodeAt(i) >= 48 && message.charCodeAt(i) <= 57) {
      len = len * 10 + (message.charCodeAt(i) - 48);
      i++;
      if (++digits > 9) throw new Error('length too long');
    }
    if (digits === 0 || message[i] !== '.') throw new Error('malformed length');
    i++;
    const start = i;
    for (let n = 0; n < len; n++) {
      if (i >= message.length) throw new Error('truncated element');
      i += message.codePointAt(i)! > 0xffff ? 2 : 1;
    }
    elems.push(message.slice(start, i));
    const term = message[i++];
    if (term === ',') continue;
    if (term !== ';') throw new Error('malformed terminator');
    out.push({ opcode: elems[0]!, args: elems.slice(1) });
    elems = [];
  }
  if (elems.length > 0) throw new Error('incomplete instruction');
  return out;
}

/** Guacamole status 0x0303 CLIENT_FORBIDDEN: the data plane's refusal of a dropped stream (IF-7 section 3.1). */
export const FORBIDDEN = '771';

/** The status of the first `ack` for a stream, or undefined when none came. */
export function ackStatus(instructions: Instruction[], stream: string): string | undefined {
  return instructions.find((i) => i.opcode === 'ack' && i.args[0] === stream)?.args[2];
}

/**
 * Text the server sent through clipboard streams, one entry per stream that
 * ended or is still open, decoded from base64 as UTF-8.
 */
export function clipboardTexts(instructions: Instruction[]): string[] {
  const open = new Map<string, string[]>();
  const out: string[] = [];
  for (const i of instructions) {
    const stream = i.args[0] ?? '';
    if (i.opcode === 'clipboard') open.set(stream, []);
    else if (i.opcode === 'blob' && open.has(stream)) open.get(stream)!.push(i.args[1] ?? '');
    else if (i.opcode === 'end' && open.has(stream)) {
      out.push(decode(open.get(stream)!));
      open.delete(stream);
    }
  }
  for (const parts of open.values()) out.push(decode(parts));
  return out;
}

function decode(parts: string[]): string {
  return parts.map((p) => Buffer.from(p, 'base64').toString('utf8')).join('');
}

/** X11 keysyms the typing helper needs: printable ASCII maps to itself, a newline to Return. */
export function keysym(ch: string): number {
  if (ch === '\n') return 0xff0d;
  const c = ch.codePointAt(0)!;
  if (c < 0x20 || c > 0x7e) throw new Error(`no keysym for character ${c}`);
  return c;
}

/** Key press and release instructions that type text, as the remote client sends them. */
export function typing(text: string): string {
  let out = '';
  for (const ch of text) out += encode('key', keysym(ch), 1) + encode('key', keysym(ch), 0);
  return out;
}

/** A line of the form "<prefix><value>" in terminal text (a command's output, not its echo). */
export function outputValue(text: string, prefix: string): string | undefined {
  for (const line of text.split(/\r?\n/)) {
    const m = line.trim().match(new RegExp(`^${prefix.replace(/[.*+?^${}()|[\]\\-]/g, '\\$&')}([A-Za-z0-9._-]+)$`));
    if (m) return m[1];
  }
  return undefined;
}
