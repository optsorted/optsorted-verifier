import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { jcs } from './jcs.js';
import { merkleRoot, verifyExport, type LedgerExport } from './verify.js';

// A synthetic export signed here; the platform's own suite runs the verifier on real exports.
const sha256 = (...p: (Buffer | string)[]) => {
  const h = createHash('sha256');
  for (const x of p) h.update(x);
  return h.digest();
};

/** `cp` overrides checkpoint fields before it is signed (a valid signature over wrong data). */
function build(
  n: number,
  cp: Record<string, unknown> = {},
  context: Record<string, string> = {},
): LedgerExport {
  const tenantId = randomUUID();
  const keyId = randomUUID();
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const signHex = (h: Buffer) =>
    sign('sha256', h, { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('hex');
  let prev = sha256(`genesis:${tenantId}`);
  const records = Array.from({ length: n }, (_, i) => {
    const canonical = {
      id: randomUUID(),
      tenant_id: tenantId,
      seq: i + 1,
      occurred_at: '2026-10-29T10:00:00.000Z',
      recorded_at: '2026-10-29T10:00:00.000Z',
      principal_ref: sha256(String(i % 2)).toString('hex'),
      event: 'given',
      purpose_ids: [randomUUID()],
      notice_version_id: null,
      language: 'en',
      channel: 'api',
      context,
      expires_at: null,
      prev_hash: prev.toString('hex'),
      key_id: keyId,
    };
    const hash = sha256(prev, jcs(canonical));
    prev = hash;
    return { ...canonical, hash: hash.toString('hex'), signature: signHex(hash) };
  });
  const payload = {
    v: 1,
    type: 'ledger_checkpoint',
    tenant_id: tenantId,
    day: '2026-10-29',
    first_seq: 1,
    last_seq: n,
    merkle_root: merkleRoot(records.map((r) => Buffer.from(r.hash, 'hex'))).toString('hex'),
    last_hash: prev.toString('hex'),
    audit_seq: 1,
    audit_hash: 'ab'.repeat(32),
    key_id: keyId,
    ...cp,
  };
  return {
    v: 1,
    type: 'ledger_export',
    tenantId,
    generatedAt: new Date().toISOString(),
    scope: { from: '2026-10-29', to: '2026-10-29' },
    records,
    checkpoints: [{ ...payload, signature: signHex(sha256(jcs(payload))) }],
    keys: [
      {
        keyId,
        spkiPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
        retiredAt: null,
      },
    ],
  };
}
const clone = (e: LedgerExport) => structuredClone(e);
const flip = (h: string) => (h[0] === '0' ? '1' : '0') + h.slice(1);

describe('verifyExport', () => {
  it('OK for an untouched export', () => {
    expect(verifyExport(build(5))).toEqual({ ok: true, records: 5, checkpoints: 1 });
  });

  it('OK with a channelMessageId context (context keys are hashed, not checked)', () => {
    const ctx = { channelMessageId: '0199c0de-0000-7000-8000-0000000000b1' };
    expect(verifyExport(build(3, {}, ctx))).toEqual({ ok: true, records: 3, checkpoints: 1 });
    const x = build(3, {}, ctx);
    x.records[1] = { ...x.records[1], context: {} };
    expect(verifyExport(x)).toMatchObject({ ok: false });
  });

  it('names the first record or checkpoint that does not verify', () => {
    const e = build(4);
    const cases: [(x: LedgerExport) => void, string][] = [
      [(x) => (x.records[2] = { ...x.records[2], event: 'withdrawn' }), 'record seq 3 (hash)'],
      [
        (x) =>
          (x.records[1] = { ...x.records[1], signature: flip(String(x.records[1]?.signature)) }),
        'record seq 2 (signature)',
      ],
      [(x) => x.records.splice(1, 1), 'record seq 2 (gap)'],
      [(x) => (x.records[0] = { ...x.records[0], key_id: randomUUID() }), 'record seq 1 (hash)'],
      [
        (x) => (x.checkpoints[0] = { ...x.checkpoints[0], merkle_root: 'ab'.repeat(32) }),
        'checkpoint 2026-10-29 (signature)',
      ],
      [(x) => (x.keys = []), 'record seq 1 (unknown_key)'],
    ];
    for (const [mutate, failure] of cases) {
      const x = clone(e);
      mutate(x);
      expect(verifyExport(x)).toMatchObject({ ok: false, failure });
    }
  });

  it('a validly signed checkpoint that disagrees with its records: merkle_root, last_hash', () => {
    expect(verifyExport(build(3, { merkle_root: 'ab'.repeat(32) }))).toMatchObject({
      ok: false,
      failure: 'checkpoint 2026-10-29 (merkle_root)',
    });
    expect(verifyExport(build(3, { last_hash: 'ab'.repeat(32) }))).toMatchObject({
      ok: false,
      failure: 'checkpoint 2026-10-29 (last_hash)',
    });
  });

  it('a principal export: non-contiguous seqs are fine, another principal_ref is not', () => {
    const e = build(6);
    const ref = String(e.records[0]?.principal_ref);
    const mine = {
      ...clone(e),
      scope: { principalRef: ref },
      records: e.records.filter((r) => r.principal_ref === ref),
      checkpoints: [],
    };
    expect(verifyExport(mine)).toEqual({ ok: true, records: 3, checkpoints: 0 });
    expect(verifyExport({ ...mine, records: e.records })).toMatchObject({
      ok: false,
      failure: 'record seq 2 (principal_ref)',
    });
  });

  it('accepts only P-256 keys: another key type under the same id is unknown', () => {
    const e = build(1);
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey;
    const keys = [
      {
        keyId: String(e.records[0]?.key_id),
        spkiPem: rsa.export({ type: 'spki', format: 'pem' }).toString(),
      },
    ];
    expect(verifyExport(e, keys)).toMatchObject({
      ok: false,
      failure: 'record seq 1 (unknown_key)',
    });
  });

  it('refuses a file that is not a v1 export', () => {
    expect(() => verifyExport({ v: 2 })).toThrow('not a v1 ledger export');
  });
});

describe('verify-ledger CLI', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'verify-ledger-'));
  const cli = path.join(import.meta.dirname, '..', 'dist', 'cli.js');
  const run = (...args: string[]) =>
    spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });
  const save = (name: string, v: unknown) => {
    const f = path.join(dir, name);
    writeFileSync(f, JSON.stringify(v));
    return f;
  };

  it('OK, BROKEN, --keys and --help with their exit codes', () => {
    const e = build(3);
    const ok = run(save('ok.json', e));
    expect([ok.status, ok.stdout.trim()]).toEqual([
      3,
      'OK (keys from the file itself, not checked against published keys) 3 records, 1 checkpoints',
    ]);

    const bad = clone(e);
    bad.records[0] = { ...bad.records[0], language: 'hi' };
    const broken = run(save('bad.json', bad));
    expect([broken.status, broken.stdout.trim()]).toEqual([1, 'BROKEN record seq 1 (hash)']);

    // --keys in the published shape (publicKeyPem) replaces the export's keys.
    const other = build(1).keys.map((k) => ({ keyId: k.keyId, publicKeyPem: k.spkiPem }));
    const wrong = run(save('ok2.json', e), '--keys', save('keys.json', { keys: other }));
    expect([wrong.status, wrong.stdout.trim()]).toEqual([1, 'BROKEN record seq 1 (unknown_key)']);
    const right = e.keys.map((k) => ({ keyId: k.keyId, publicKeyPem: k.spkiPem }));
    const good = run(save('ok3.json', e), '--keys', save('keys2.json', { keys: right }));
    expect([good.status, good.stdout.trim(), good.stderr]).toEqual([
      0,
      'OK 3 records, 1 checkpoints',
      '',
    ]);

    const help = run('--help');
    expect([help.status, help.stdout]).toEqual([
      0,
      expect.stringContaining('verify-ledger <export.json>'),
    ]);
    expect(run().status).toBe(2);
    expect(run(path.join(dir, 'missing.json')).status).toBe(2);
    expect(run(save('v2.json', { v: 2 })).status).toBe(2);
  });
});
