#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { loadKeys } from './keys.js';
import { printable } from './printable.js';
import { verifyExport } from './verify.js';

const USAGE = `Usage: verify-ledger <export.json> [--keys <file|url>]

Checks a ledger export offline: each record's hash and ES256 signature, the chain links
(contiguous for a date-range export), and every included checkpoint's signature, Merkle root
and chain head. Node 24 or later; no network unless --keys is a URL.

  --keys <file|url>  verify against these public keys instead of the export's own, e.g.
                     https://<host>/.well-known/<slug>/ledger-keys.json or a saved copy
  -h, --help         show this help

It proves that every record and checkpoint in the file is genuine and linked, not that none
was left out. Without --keys it trusts the keys inside the export: pass the published keys to
check that the organisation signed it.

With --keys, prints "OK <n> records, <m> checkpoints" (exit 0) or "BROKEN <what> (<reason>)"
(exit 1). Without --keys a pass prints "OK (keys from the file itself, not checked against
published keys) <n> records, <m> checkpoints" and exits 3: exit 0 is only for a pass against
--keys. Exit 2: usage error or unreadable input.`;

async function main(argv: string[]): Promise<number> {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: { keys: { type: 'string' }, help: { type: 'boolean', short: 'h' } },
    });
  } catch (err) {
    console.error(`${(err as Error).message}\n\n${USAGE}`);
    return 2;
  }
  const { values, positionals } = parsed;
  if (values.help) {
    console.log(USAGE);
    return 0;
  }
  const [file] = positionals;
  if (!file || positionals.length > 1) {
    console.error(USAGE);
    return 2;
  }
  let result;
  try {
    const exp: unknown = JSON.parse(await readFile(file, 'utf8'));
    const keys = values.keys ? await loadKeys(values.keys) : undefined;
    result = verifyExport(exp, keys);
  } catch (err) {
    console.error(`error: ${printable((err as Error).message)}`);
    return 2;
  }
  if (result.ok) {
    const note = values.keys
      ? ''
      : '(keys from the file itself, not checked against published keys) ';
    console.log(
      `OK ${note}${String(result.records)} records, ${String(result.checkpoints)} checkpoints`,
    );
    return values.keys ? 0 : 3;
  }
  console.log(`BROKEN ${printable(result.failure)}`);
  return 1;
}

process.exitCode = await main(process.argv.slice(2));
