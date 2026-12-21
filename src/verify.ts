import { createHash, createPublicKey, verify, type KeyObject } from 'node:crypto';
import { jcs } from './jcs.js';

export { jcs } from './jcs.js';

/**
 * Ledger export v1 (SPEC.md): records carry the canonical record fields plus `hash` and
 * `signature` (lowercase hex); checkpoints carry the signed payload plus `signature`; keys are
 * every ES256 public key that signed the tenant's ledger, retired ones included.
 */
export interface LedgerExport {
  v: 1;
  type: 'ledger_export';
  tenantId: string;
  generatedAt: string;
  scope: { from: string; to: string } | { principalRef: string };
  records: Record<string, unknown>[];
  checkpoints: Record<string, unknown>[];
  keys: { keyId: string; spkiPem: string; retiredAt: string | null }[];
}

/** A public key: the export's own shape, or the `/.well-known/<slug>/ledger-keys.json` one. */
export interface KeyInput {
  keyId: string;
  spkiPem?: string;
  publicKeyPem?: string;
}

export type VerifyResult =
  | { ok: true; records: number; checkpoints: number }
  /** `failure` names the first thing that does not verify, e.g. `record seq 3 (signature)`. */
  | { ok: false; records: number; failure: string };

const sha256 = (...parts: (Buffer | string)[]) => {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
};
const HEX = /^(?:[0-9a-f]{2})+$/;
const hex = (v: unknown): Buffer | null =>
  typeof v === 'string' && HEX.test(v) ? Buffer.from(v, 'hex') : null;
const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

/** RFC 6962 §2.1 Merkle Tree Hash, as the platform's checkpoints (SPEC.md). */
export function merkleRoot(hashes: readonly Buffer[]): Buffer {
  if (!hashes.length) return sha256();
  const mth = (from: number, to: number): Buffer => {
    if (to - from === 1) return sha256(Buffer.from([0]), hashes[from] as Buffer);
    let k = 1;
    while (k * 2 < to - from) k *= 2;
    return sha256(Buffer.from([1]), mth(from, from + k), mth(from + k, to));
  };
  return mth(0, hashes.length);
}

/** An ES256 public key from SPKI PEM; undefined for any other key type or curve. */
export function p256Key(pem: string): KeyObject | undefined {
  const key = createPublicKey(pem);
  const ok =
    key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails?.namedCurve === 'prime256v1';
  return ok ? key : undefined;
}

const sigValid = (key: KeyObject, hash: Buffer, signature: Buffer | null) =>
  signature !== null && verify('sha256', hash, { key, dsaEncoding: 'ieee-p1363' }, signature);

/** Throws when `v` is not a v1 ledger export (the shape only; verifyExport checks the rest). */
function assertExport(v: unknown): asserts v is LedgerExport {
  const ok =
    isObject(v) &&
    v.v === 1 &&
    v.type === 'ledger_export' &&
    typeof v.tenantId === 'string' &&
    isObject(v.scope) &&
    Array.isArray(v.records) &&
    v.records.every(isObject) &&
    Array.isArray(v.checkpoints) &&
    v.checkpoints.every(isObject) &&
    Array.isArray(v.keys);
  if (!ok) throw new Error('not a v1 ledger export');
}

/**
 * Checks an export offline, exactly as `ledger:verify` checks the stored ledger: per record the
 * tenant, seq order, prev_hash link (to the genesis hash for seq 1, to the previous record when it
 * is included; a range export must be contiguous), the recomputed hash and the ES256 signature
 * under its key; per checkpoint its signature, that every record it covers is included, its Merkle
 * root and its chain head. `keys` replaces the export's own keys (e.g. the published ones).
 */
export function verifyExport(input: unknown, keys?: readonly KeyInput[]): VerifyResult {
  assertExport(input);
  const exp = input;
  const publicKeys = new Map<string, KeyObject>();
  for (const k of (keys ?? exp.keys) as readonly KeyInput[]) {
    const pem = k.spkiPem ?? k.publicKeyPem;
    const key = typeof pem === 'string' ? p256Key(pem) : undefined;
    // Only P-256 keys: a key of another type is ignored, so its records are `unknown_key`.
    if (typeof k.keyId === 'string' && key) publicKeys.set(k.keyId, key);
  }
  const range = 'from' in exp.scope;
  const principalRef = 'principalRef' in exp.scope ? exp.scope.principalRef : undefined;

  let count = 0;
  const fail = (failure: string): VerifyResult => ({ ok: false, records: count, failure });
  const hashes = new Map<number, Buffer>();
  let prev: { seq: number; hash: Buffer } | undefined;
  for (const r of exp.records) {
    const seq = r.seq;
    if (typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq < 1) {
      return fail(`record ${String(count + 1)} (seq)`);
    }
    const at = `record seq ${String(seq)}`;
    if (r.tenant_id !== exp.tenantId) return fail(`${at} (tenant_id)`);
    if (principalRef !== undefined && r.principal_ref !== principalRef) {
      return fail(`${at} (principal_ref)`);
    }
    if (prev && seq <= prev.seq) return fail(`${at} (duplicate)`);
    if (range && prev && seq !== prev.seq + 1)
      return fail(`record seq ${String(prev.seq + 1)} (gap)`);
    const prevHash = hex(r.prev_hash);
    const hash = hex(r.hash);
    if (!prevHash || !hash) return fail(`${at} (hash)`);
    const linked =
      seq === 1 ? sha256(`genesis:${exp.tenantId}`) : prev?.seq === seq - 1 ? prev.hash : undefined;
    if (linked && !prevHash.equals(linked)) return fail(`${at} (prev_hash)`);
    const canonical = { ...r };
    delete canonical.hash;
    delete canonical.signature;
    let computed: Buffer;
    try {
      computed = sha256(prevHash, jcs(canonical));
    } catch {
      return fail(`${at} (hash)`);
    }
    if (!computed.equals(hash)) return fail(`${at} (hash)`);
    const key = typeof r.key_id === 'string' ? publicKeys.get(r.key_id) : undefined;
    if (!key) return fail(`${at} (unknown_key)`);
    if (!sigValid(key, hash, hex(r.signature))) return fail(`${at} (signature)`);
    hashes.set(seq, hash);
    prev = { seq, hash };
    count++;
  }

  for (const cp of exp.checkpoints) {
    const at = `checkpoint ${typeof cp.day === 'string' ? cp.day : '?'}`;
    if (cp.tenant_id !== exp.tenantId) return fail(`${at} (tenant_id)`);
    const { signature, ...payload } = cp;
    let digest: Buffer;
    try {
      digest = sha256(jcs(payload));
    } catch {
      return fail(`${at} (signature)`);
    }
    const key = typeof cp.key_id === 'string' ? publicKeys.get(cp.key_id) : undefined;
    if (!key) return fail(`${at} (unknown_key)`);
    if (!sigValid(key, digest, hex(signature))) return fail(`${at} (signature)`);
    const first = cp.first_seq;
    const last = cp.last_seq;
    if (typeof first !== 'number' || typeof last !== 'number') return fail(`${at} (range)`);
    const covered: Buffer[] = [];
    for (let s = first; s <= last; s++) {
      const h = hashes.get(s);
      if (!h) return fail(`${at} (missing record seq ${String(s)})`);
      covered.push(h);
    }
    const root = hex(cp.merkle_root);
    if (!root?.equals(merkleRoot(covered))) return fail(`${at} (merkle_root)`);
    // The head it signed; an empty day carries the previous head, checked when it is included.
    const head = hashes.get(last);
    if (head && !hex(cp.last_hash)?.equals(head)) return fail(`${at} (last_hash)`);
  }
  return { ok: true, records: count, checkpoints: exp.checkpoints.length };
}
