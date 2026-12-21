import { readFile } from 'node:fs/promises';
import type { KeyInput } from './verify.js';

/** Plain http only to this machine: keys fetched over the network must come over TLS. */
const LOCAL = /^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\]|[a-z0-9-]+\.localhost)(?::\d+)?\//i;

/** `--keys`: a saved or published `ledger-keys.json` (a file path or an https URL). */
export async function loadKeys(src: string): Promise<KeyInput[]> {
  if (/^http:/i.test(src) && !LOCAL.test(src)) {
    throw new Error('keys: use an https URL (plain http only for localhost)');
  }
  const text = /^https?:\/\//i.test(src)
    ? await fetch(src).then((r) => {
        if (!r.ok) throw new Error(`keys: HTTP ${String(r.status)}`);
        return r.text();
      })
    : await readFile(src, 'utf8');
  const body = JSON.parse(text) as { keys?: unknown };
  if (!Array.isArray(body.keys)) throw new Error('keys: no "keys" array');
  return body.keys as KeyInput[];
}
