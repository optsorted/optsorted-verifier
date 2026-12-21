/**
 * RFC 8785 JSON Canonicalization Scheme: a standalone copy of the platform's canonicaliser, so the
 * verifier has no dependency. jcs.test.ts pins it to the RFC's vectors.
 */
export function jcs(value: unknown): string {
  if (value === null || typeof value === 'boolean') return String(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('jcs: NaN and Infinity are not JSON');
    return JSON.stringify(value);
  }
  if (typeof value === 'string') {
    // In a /u regex a valid surrogate pair is one code point, so \p{Cs} only matches lone ones.
    if (/\p{Cs}/u.test(value)) throw new TypeError('jcs: lone surrogate in string');
    return JSON.stringify(value);
  }
  // Array.from visits holes as undefined, so sparse arrays throw too.
  if (Array.isArray(value)) return `[${Array.from(value as unknown[], jcs).join(',')}]`;
  const proto: unknown = typeof value === 'object' ? Object.getPrototypeOf(value) : undefined;
  if (proto === Object.prototype || proto === null) {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort();
    return `{${keys.map((k) => `${jcs(k)}:${jcs(obj[k])}`).join(',')}}`;
  }
  throw new TypeError(`jcs: not a JSON value (${typeof value})`);
}
