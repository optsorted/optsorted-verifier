import { createHash, generateKeyPairSync, type KeyObject, randomUUID, sign } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { crc32, deflateRawSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { verifyBundle } from './bundle.js';
import { jcs } from './jcs.js';
import { readZip } from './zip.js';

// Synthetic bundles signed here; the platform's own suite also runs the verifier on real ones.

/** A minimal ZIP (deflated entries, no data descriptor), as the platform's writer lays it out. */
function zip(files: [string, Buffer][]): Buffer {
  const parts: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  for (const [name, data] of files) {
    const n = Buffer.from(name);
    const c = deflateRawSync(data);
    const head = Buffer.alloc(30);
    head.writeUInt32LE(0x04034b50, 0);
    head.writeUInt16LE(20, 4);
    head.writeUInt16LE(8, 8);
    head.writeUInt32LE(crc32(data), 14);
    head.writeUInt32LE(c.length, 18);
    head.writeUInt32LE(data.length, 22);
    head.writeUInt16LE(n.length, 26);
    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(8, 10);
    cd.writeUInt32LE(crc32(data), 16);
    cd.writeUInt32LE(c.length, 20);
    cd.writeUInt32LE(data.length, 24);
    cd.writeUInt16LE(n.length, 28);
    cd.writeUInt32LE(offset, 42);
    parts.push(head, n, c);
    central.push(cd, n);
    offset += 30 + n.length + c.length;
  }
  const cdBuf = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(cdBuf.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...parts, cdBuf, end]);
}

const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const other = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const sha = (b: Buffer | string) => createHash('sha256').update(b).digest('hex');

function bundle(
  opts: {
    drop?: string;
    add?: string;
    change?: string;
    key?: typeof privateKey;
    /** The reduced form: ledger/keys.json, the export listed as omitted. */
    reduced?: boolean;
  } = {},
): Buffer {
  const tenantId = randomUUID();
  const keyId = randomUUID();
  const exp = {
    v: 1,
    type: 'ledger_export',
    tenantId,
    generatedAt: new Date().toISOString(),
    scope: { from: '2026-10-01', to: '2026-10-29' },
    keys: [
      {
        keyId,
        spkiPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
        retiredAt: null,
      },
    ],
    checkpoints: [],
    records: [],
  };
  const content: [string, Buffer][] = [
    opts.reduced
      ? ['ledger/keys.json', Buffer.from(JSON.stringify({ tenantId, keys: exp.keys }))]
      : ['ledger/export.json', Buffer.from(JSON.stringify(exp))],
    ['README.txt', Buffer.from('What each file is.\n')],
  ];
  const manifest = {
    v: 1,
    type: 'evidence_manifest',
    tenantId,
    bundleId: randomUUID(),
    range: { from: '2026-10-01', to: '2026-10-29' },
    generatedAt: new Date().toISOString(),
    files: content.map(([p, b]) => ({ path: p, sha256: sha(b), bytes: b.length })),
    verify: { ledger: 'OK 0 records, 0 checkpoints' },
    keyId,
    ...(opts.reduced ? { omitted: ['ledger/export.json'] } : {}),
  };
  const digest = createHash('sha256').update(jcs(manifest)).digest();
  const sig = sign('sha256', digest, { key: opts.key ?? privateKey, dsaEncoding: 'ieee-p1363' });
  let files: [string, Buffer][] = [
    ...content,
    ['manifest.json', Buffer.from(JSON.stringify(manifest))],
    ['manifest.sig', Buffer.from(sig.toString('hex'))],
  ];
  if (opts.drop) files = files.filter(([p]) => p !== opts.drop);
  if (opts.change) {
    // A manifest's JSON whitespace is not signed (JCS), so a value changes there.
    const edit = (p: string, b: Buffer) =>
      p === 'manifest.json'
        ? Buffer.from(b.toString().replace('2026-10-01', '2026-09-01'))
        : Buffer.from(`${b.toString()} `);
    files = files.map(([p, b]) => [p, p === opts.change ? edit(p, b) : b]);
  }
  if (opts.add) files.push([opts.add, Buffer.from('extra')]);
  return zip(files);
}

describe('readZip', () => {
  it('reads what it is given, and names the entry whose bytes changed', () => {
    const z = zip([['a.txt', Buffer.from('hello hello hello')]]);
    expect(readZip(z).get('a.txt')?.toString()).toBe('hello hello hello');
    const bad = Buffer.from(z);
    bad[36] = (bad[36] ?? 0) ^ 0xff; // inside a.txt's deflated data
    expect(() => readZip(bad)).toThrow(/^a\.txt \((crc|data)\)$/);
    expect(() => readZip(Buffer.from('not a zip at all, nowhere near 22 bytes'))).toThrow(/zip/);
  });

  it('refuses an archive whose declared sizes pass the cap, before inflating (zip bomb)', () => {
    const z = zip([['a.txt', Buffer.alloc(4096)]]);
    expect(() => readZip(z, 4095)).toThrow('zip (too large)');
    expect(readZip(z, 4096).get('a.txt')?.length).toBe(4096);
  });
});

describe('verifyBundle', () => {
  it('OK for an intact bundle', () => {
    expect(verifyBundle(bundle())).toEqual({
      ok: true,
      files: 2,
      ledger: true,
      records: 0,
      checkpoints: 0,
    });
  });

  it('the reduced form: no ledger check, only when the signed manifest omits the export', () => {
    expect(verifyBundle(bundle({ reduced: true }))).toEqual({ ok: true, files: 2, ledger: false });
    // An export smuggled in beside an "omitted" manifest is refused, as is a missing key file.
    expect(verifyBundle(bundle({ reduced: true, add: 'ledger/export.json' }))).toEqual({
      ok: false,
      failure: 'ledger/export.json (omitted but present)',
    });
    expect(verifyBundle(bundle({ reduced: true, drop: 'ledger/keys.json' }))).toEqual({
      ok: false,
      failure: 'ledger/keys.json (missing)',
    });
    // A full bundle without its export is broken, never read as reduced.
    expect(verifyBundle(bundle({ drop: 'ledger/export.json' }))).toEqual({
      ok: false,
      failure: 'ledger/export.json (missing)',
    });
  });

  it('names the file: changed, removed, added; and a bad signature', () => {
    expect(verifyBundle(bundle({ change: 'README.txt' }))).toEqual({
      ok: false,
      failure: 'README.txt (hash)',
    });
    expect(verifyBundle(bundle({ drop: 'README.txt' }))).toEqual({
      ok: false,
      failure: 'README.txt (missing)',
    });
    expect(verifyBundle(bundle({ add: 'extra.txt' }))).toEqual({
      ok: false,
      failure: 'extra.txt (unlisted)',
    });
    expect(verifyBundle(bundle({ key: other.privateKey }))).toEqual({
      ok: false,
      failure: 'manifest.sig (signature)',
    });
    expect(verifyBundle(bundle({ change: 'manifest.json' }))).toEqual({
      ok: false,
      failure: 'manifest.sig (signature)',
    });
    expect(verifyBundle(bundle({ drop: 'manifest.sig' }))).toEqual({
      ok: false,
      failure: 'manifest.sig (missing)',
    });
  });

  it('the CLI: exit 3 without --keys, 0 with matching keys, 1 with wrong keys or a broken bundle', () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'verify-bundle-'));
    const good = path.join(dir, 'good.zip');
    const bad = path.join(dir, 'bad.zip');
    const bundleBytes = bundle();
    writeFileSync(good, bundleBytes);
    writeFileSync(bad, bundle({ add: 'x.txt' }));
    const cli = path.join(import.meta.dirname, '..', 'dist', 'bundle-cli.js');
    const run = (f: string, ...a: string[]) =>
      spawnSync(process.execPath, [cli, f, ...a], { encoding: 'utf8' });
    const ok = run(good);
    expect(ok.status).toBe(3);
    expect(ok.stdout).toBe(
      'OK (keys from the file itself, not checked against published keys) 2 files, 0 records, 0 checkpoints\n',
    );
    // Published-shape keys: the bundle's own key id with the right or a wrong public key.
    const { keys } = JSON.parse(
      readZip(bundleBytes).get('ledger/export.json')?.toString() ?? '',
    ) as { keys: { keyId: string }[] };
    const keyFile = (name: string, pub: KeyObject) => {
      const f = path.join(dir, name);
      const publicKeyPem = pub.export({ type: 'spki', format: 'pem' });
      writeFileSync(f, JSON.stringify({ keys: [{ keyId: keys[0]?.keyId, publicKeyPem }] }));
      return f;
    };
    const matching = run(good, '--keys', keyFile('k.json', publicKey));
    expect([matching.status, matching.stdout]).toEqual([
      0,
      'OK 2 files, 0 records, 0 checkpoints\n',
    ]);
    expect(run(good, '--keys', keyFile('w.json', other.publicKey)).status).toBe(1);
    const broken = run(bad);
    expect(broken.status).toBe(1);
    expect(broken.stdout).toBe('BROKEN x.txt (unlisted)\n');
    expect(run(path.join(dir, 'missing.zip')).status).toBe(2);
    // A hostile entry name cannot rewrite the terminal line: control characters are escaped.
    const evil = path.join(dir, 'evil.zip');
    writeFileSync(evil, bundle({ add: '\r\u001b[2KOK' }));
    expect(run(evil).stdout).toBe('BROKEN \\u000d\\u001b[2KOK (unlisted)\n');
    // Keys over plain http are refused unless they come from this machine.
    expect(run(good, '--keys', 'http://example.test/.well-known/x/ledger-keys.json').stderr).toBe(
      'error: keys: use an https URL (plain http only for localhost)\n',
    );
    const reduced = path.join(dir, 'reduced.zip');
    writeFileSync(reduced, bundle({ reduced: true }));
    expect([run(reduced).status, run(reduced).stdout]).toEqual([
      3,
      'OK (keys from the file itself, not checked against published keys) 2 files, ledger export omitted\n',
    ]);
  });
});
