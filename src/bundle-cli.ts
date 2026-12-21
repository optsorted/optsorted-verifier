#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { verifyBundle } from './bundle.js';
import { loadKeys } from './keys.js';
import { printable } from './printable.js';

const USAGE = `Usage: verify-bundle <bundle.zip> [--keys <file|url>]

Checks an evidence bundle offline: the ES256 signature of manifest.json (manifest.sig), that the
archive holds exactly the files the manifest lists with their SHA-256 and sizes, then the
embedded ledger export (ledger/export.json) as verify-ledger does. Node 24 or later; no network
unless --keys is a URL. A bundle whose signed manifest lists ledger/export.json under "omitted"
(asked for by a role that may not read the ledger) has ledger/keys.json instead and no ledger
check: it prints "OK <n> files, ledger export omitted".

  --keys <file|url>  verify against these public keys instead of the export's own, e.g.
                     https://<host>/.well-known/<slug>/ledger-keys.json or a saved copy
  -h, --help         show this help

Without --keys it trusts the keys inside the bundle: pass the published keys to check that the
organisation signed it.

With --keys, prints "OK <n> files, <r> records, <c> checkpoints" (exit 0) or
"BROKEN <file> (<reason>)" (exit 1). Without --keys a pass prints "OK (keys from the file itself,
not checked against published keys) <n> files, <r> records, <c> checkpoints" and exits 3: exit 0
is only for a pass against --keys. Exit 2: usage error or unreadable input.`;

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
    const zip = await readFile(file);
    const keys = values.keys ? await loadKeys(values.keys) : undefined;
    result = verifyBundle(zip, keys);
  } catch (err) {
    console.error(`error: ${printable((err as Error).message)}`);
    return 2;
  }
  if (result.ok) {
    const note = values.keys
      ? ''
      : '(keys from the file itself, not checked against published keys) ';
    const ledger = result.ledger
      ? `${String(result.records)} records, ${String(result.checkpoints)} checkpoints`
      : 'ledger export omitted';
    console.log(`OK ${note}${String(result.files)} files, ${ledger}`);
    return values.keys ? 0 : 3;
  }
  console.log(`BROKEN ${printable(result.failure)}`);
  return 1;
}

process.exitCode = await main(process.argv.slice(2));
