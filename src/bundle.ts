import { createHash, verify } from 'node:crypto';
import { jcs } from './jcs.js';
import { p256Key, verifyExport, type KeyInput } from './verify.js';
import { readZip } from './zip.js';

export { readZip } from './zip.js';

/**
 * Evidence bundle manifest v1 (SPEC.md): every other file's SHA-256 and size, the
 * platform's verify results, signed ES256 (IEEE P1363, hex in `manifest.sig`) over
 * SHA-256(JCS(manifest)) with the tenant's ledger key `keyId`.
 */
export interface EvidenceManifest {
  v: 1;
  type: 'evidence_manifest';
  tenantId: string;
  bundleId: string;
  range: { from: string; to: string };
  generatedAt: string;
  files: { path: string; sha256: string; bytes: number }[];
  verify: Record<string, string>;
  keyId: string;
  /**
   * Files deliberately left out: `ledger/export.json` when the requester's role may not read the
   * ledger. The bundle then carries `ledger/keys.json` (the public keys) instead.
   */
  omitted?: string[];
}

export const MANIFEST = 'manifest.json';
export const SIGNATURE = 'manifest.sig';
export const LEDGER_EXPORT = 'ledger/export.json';
export const LEDGER_KEYS = 'ledger/keys.json';

export type BundleResult =
  /** `ledger` false: the signed manifest says the ledger export was left out (no counts). */
  | { ok: true; files: number; ledger: true; records: number; checkpoints: number }
  | { ok: true; files: number; ledger: false }
  /** `failure` names the first file (or `zip`) that does not verify and why. */
  | { ok: false; failure: string };

const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

/**
 * Checks a bundle offline: the manifest's signature (under `keys`, else the keys inside the
 * embedded ledger export), that the archive holds exactly the listed files with their hashes and
 * sizes, then the embedded ledger export through verifyExport.
 */
export function verifyBundle(zip: Buffer, keys?: readonly KeyInput[]): BundleResult {
  const fail = (failure: string): BundleResult => ({ ok: false, failure });
  let files: Map<string, Buffer>;
  try {
    files = readZip(zip);
  } catch (err) {
    return fail((err as Error).message);
  }
  const rawManifest = files.get(MANIFEST);
  const sig = files.get(SIGNATURE)?.toString('utf8').trim();
  if (!rawManifest) return fail(`${MANIFEST} (missing)`);
  if (sig === undefined) return fail(`${SIGNATURE} (missing)`);
  let parsed: unknown;
  let exp: unknown;
  try {
    parsed = JSON.parse(rawManifest.toString('utf8'));
  } catch {
    return fail(`${MANIFEST} (json)`);
  }
  if (
    !isObject(parsed) ||
    parsed.v !== 1 ||
    parsed.type !== 'evidence_manifest' ||
    !Array.isArray(parsed.files)
  ) {
    return fail(`${MANIFEST} (not a v1 evidence manifest)`);
  }
  const manifest = parsed as unknown as EvidenceManifest;
  // Only the signed manifest can say the export was left out (checked below, before trusting it).
  const reduced = Array.isArray(manifest.omitted) && manifest.omitted.includes(LEDGER_EXPORT);
  const source = reduced ? LEDGER_KEYS : LEDGER_EXPORT;
  try {
    exp = JSON.parse(files.get(source)?.toString('utf8') ?? 'null');
  } catch {
    return fail(`${source} (json)`);
  }
  if (!isObject(exp)) return fail(`${source} (missing)`);
  if (exp.tenantId !== manifest.tenantId) return fail(`${source} (tenantId)`);
  if (reduced && files.has(LEDGER_EXPORT)) return fail(`${LEDGER_EXPORT} (omitted but present)`);

  const pool = (keys ?? (Array.isArray(exp.keys) ? exp.keys : [])) as readonly KeyInput[];
  const key = pool.find((k) => k.keyId === manifest.keyId);
  const pem = key?.spkiPem ?? key?.publicKeyPem;
  if (!pem) return fail(`${SIGNATURE} (unknown_key)`);
  let valid: boolean;
  try {
    const digest = createHash('sha256').update(jcs(manifest)).digest();
    const pub = p256Key(pem);
    valid =
      pub !== undefined &&
      /^(?:[0-9a-f]{2})+$/.test(sig) &&
      verify('sha256', digest, { key: pub, dsaEncoding: 'ieee-p1363' }, Buffer.from(sig, 'hex'));
  } catch {
    valid = false;
  }
  if (!valid) return fail(`${SIGNATURE} (signature)`);

  const listed = new Set<string>();
  for (const f of manifest.files) {
    const data = files.get(f.path);
    if (!data) return fail(`${f.path} (missing)`);
    const hash = createHash('sha256').update(data).digest('hex');
    if (hash !== f.sha256 || data.length !== f.bytes) return fail(`${f.path} (hash)`);
    listed.add(f.path);
  }
  for (const name of files.keys()) {
    if (name !== MANIFEST && name !== SIGNATURE && !listed.has(name)) {
      return fail(`${name} (unlisted)`);
    }
  }
  if (reduced) return { ok: true, files: listed.size, ledger: false };
  let ledger;
  try {
    ledger = verifyExport(exp, keys);
  } catch (err) {
    return fail(`${LEDGER_EXPORT} (${(err as Error).message})`);
  }
  if (!ledger.ok) return fail(`${LEDGER_EXPORT}: ${ledger.failure}`);
  return {
    ok: true,
    files: listed.size,
    ledger: true,
    records: ledger.records,
    checkpoints: ledger.checkpoints,
  };
}
