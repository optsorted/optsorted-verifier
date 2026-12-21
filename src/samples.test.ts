import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { verifyBundle } from './bundle.js';
import { verifyExport, type KeyInput } from './verify.js';

// The committed samples (samples/README.md): they must keep verifying with this code.
const dir = path.join(import.meta.dirname, '..', 'samples');
const json = (f: string): unknown => JSON.parse(readFileSync(path.join(dir, f), 'utf8'));
const { keys } = json('ledger-keys.json') as { keys: KeyInput[] };

describe('samples', () => {
  it('the valid export is OK against the published keys, the tampered one BROKEN at seq 3', () => {
    expect(verifyExport(json('ledger-export.json'), keys)).toEqual({
      ok: true,
      records: 7,
      checkpoints: 2,
    });
    expect(verifyExport(json('ledger-export-tampered.json'), keys)).toEqual({
      ok: false,
      records: 2,
      failure: 'record seq 3 (hash)',
    });
  });

  it('the evidence bundle is OK against the published keys', () => {
    const zip = readFileSync(path.join(dir, 'evidence-bundle.zip'));
    expect(verifyBundle(zip, keys)).toEqual({
      ok: true,
      files: 3,
      ledger: true,
      records: 7,
      checkpoints: 2,
    });
  });
});
