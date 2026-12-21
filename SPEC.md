# Ledger scheme v1 and the files the verifier reads

This is what the verifier checks, precisely enough to write another verifier. It covers ledger
scheme v1. A future scheme gets a new version, and v1 records stay verifiable.

## Design in brief

- Each organisation has one consent ledger, an append-only chain of records numbered by `seq`
  from 1 with no gaps.
- Records are pseudonymous. A person appears only as `principal_ref`, a keyed hash (HMAC) under
  a per-person key. When a person's data is erased, that key is destroyed. The records stay, and
  the chain still verifies, but they can no longer be linked to the person.
- Each record is canonicalised with RFC 8785 (JCS), hashed with SHA-256 together with the
  previous record's hash, and signed with ECDSA P-256 (ES256).
- Once a day, a signed checkpoint commits to that day's records with an RFC 6962 Merkle root.

## Canonical record

A record is a JSON object with exactly these keys:
`id, tenant_id, seq, occurred_at, recorded_at, principal_ref, event, purpose_ids,
notice_version_id, language, channel, context, expires_at, prev_hash, key_id`.

- Every key is always present. A missing value is JSON `null` (`notice_version_id`, `language`,
  `expires_at`).
- **uuids** (`id`, `tenant_id`, `notice_version_id`, `key_id`, each `purpose_ids` item): lowercase,
  hyphenated 8-4-4-4-12.
- **Bytes** (`principal_ref`, `prev_hash`): lowercase hex, no prefix (64 characters for 32 bytes).
- **Timestamps** (`occurred_at`, `recorded_at`, `expires_at`): `YYYY-MM-DDTHH:mm:ss.sssZ`, UTC,
  exactly three fractional digits.
- **`seq`**: a JSON integer.
- **`purpose_ids`**: an array, deduplicated and sorted ascending.
- **`context`**: an object of string values (`{}` when empty), e.g. `requestId`, `campaignId`.
  Its keys are hashed like every other field.
- **`event`**: `given`, `denied`, `withdrawn`, `renewed`, `expired`, `legacy_notice_sent` or
  `erased`. **`channel`**: where the event was captured (`web`, `api`, `email`, …).

Canonicalisation is RFC 8785: object keys sorted by UTF-16 code units, no whitespace, numbers in
the ECMAScript form, non-ASCII characters as UTF-8 (not `\u` escapes).

## Hash and signature

```
genesis   = SHA-256(UTF-8("genesis:" + tenant_id))
hash      = SHA-256(prev_hash_bytes || UTF-8(JCS(record)))
signature = ECDSA-P256-SHA256 over the 32 hash bytes, as IEEE P1363 r||s (64 bytes)
```

`prev_hash` is the previous record's 32 raw hash bytes, or `genesis` for `seq` 1. The signature
is what JOSE calls ES256 and WebCrypto verifies with
`verify({ name: 'ECDSA', hash: 'SHA-256' }, key, signature, hash)`. `key_id` names the key and
is itself part of the hashed record.

**Test vector.** Tenant `0199c0de-0000-7000-8000-00000000000a`:

- genesis = `56d78caa0fac022cf6bfa98f5bc27059ebbf1ac8814c3134d30cb708b7afff31`
- canonical record:
  `{"channel":"api","context":{"requestId":"req-1"},"event":"given","expires_at":"2027-10-12T10:00:00.123Z","id":"0199c0de-0000-7000-8000-000000000001","key_id":"0199c0de-0000-7000-8000-0000000000ff","language":"en","notice_version_id":"0199c0de-0000-7000-8000-0000000000aa","occurred_at":"2026-10-12T10:00:00.123Z","prev_hash":"56d78caa0fac022cf6bfa98f5bc27059ebbf1ac8814c3134d30cb708b7afff31","principal_ref":"abababababababababababababababababababababababababababababababab","purpose_ids":["0199c0de-0000-7000-8000-00000000000b","0199c0de-0000-7000-8000-00000000000c"],"recorded_at":"2026-10-12T10:00:01.004Z","seq":1,"tenant_id":"0199c0de-0000-7000-8000-00000000000a"}`
- hash = `8ecbc67dcc01420cd6b5945c559b3211fdd7bd4e2183cd314440f1e1125970d7`

## Checkpoints

One checkpoint per organisation and UTC day covers the records from the previous checkpoint's
`last_seq + 1` to the last record of that day. Ranges are contiguous. A day without records gets
a checkpoint with `last_seq = first_seq - 1`, the empty Merkle root and the previous `last_hash`.

**Merkle root** (RFC 6962 §2.1): the leaves are the records' 32-byte hashes in `seq` order;
leaf = SHA-256(0x00 || hash), node = SHA-256(0x01 || left || right), split at the largest power
of two below n. The empty tree is SHA-256 of the empty string.

**Signed payload**: the JCS of exactly these keys: `v` (1), `type` (`"ledger_checkpoint"`),
`tenant_id`, `day` (`YYYY-MM-DD`), `first_seq`, `last_seq`, `merkle_root`, `last_hash` (the hash
of record `last_seq`), `audit_seq` and `audit_hash` (the head of the organisation's internal audit
log when it was signed; the offline verifier does not check them), `key_id`. The signature is
ES256 over SHA-256(UTF-8(JCS(payload))), encoded as for records.

**Test vector.** Leaf i (1-based) is 32 bytes of value i. Roots: 1 leaf
`dcffe786ded16d283c663846ad0c4ff26558fccde36ca9d30b2ea19eade9fc0e`; 2
`3a066e0f40c6a1981ebfa60d2411625d0517ae22c2fc8c7c1784ff8a75c78565`; 3
`df896896c799531f1fd1e556cea26a6989ab06853bcbfdd3e4f5097a611f658f`; 7
`a01b0568e97f4a883e53549ff9e936845853334158de367ad483d981b3142f4a`. The payload with the 7-leaf
root, the tenant above, day `2026-10-12`, seqs 1 to 7, `last_hash` = the record vector's hash,
`audit_seq` 12, `audit_hash` `ab` × 32 and key `0199c0de-0000-7000-8000-0000000000ff`:

```
{"audit_hash":"abababababababababababababababababababababababababababababababab","audit_seq":12,"day":"2026-10-12","first_seq":1,"key_id":"0199c0de-0000-7000-8000-0000000000ff","last_hash":"8ecbc67dcc01420cd6b5945c559b3211fdd7bd4e2183cd314440f1e1125970d7","last_seq":7,"merkle_root":"a01b0568e97f4a883e53549ff9e936845853334158de367ad483d981b3142f4a","tenant_id":"0199c0de-0000-7000-8000-00000000000a","type":"ledger_checkpoint","v":1}
```

hashes to `575cc516683f7638d4909c7954d63c2071843638d226cbbddb95637519176ab0`.

## Ledger export (v1)

```json
{
  "v": 1,
  "type": "ledger_export",
  "tenantId": "<uuid>",
  "generatedAt": "<ISO 8601>",
  "scope": { "from": "YYYY-MM-DD", "to": "YYYY-MM-DD" },
  "keys": [{ "keyId": "<uuid>", "spkiPem": "-----BEGIN PUBLIC KEY-----…", "retiredAt": null }],
  "checkpoints": [{ "…signed payload…": "", "signature": "<hex>" }],
  "records": [{ "…canonical record…": "", "hash": "<hex>", "signature": "<hex>" }]
}
```

- A **date-range** export (`scope: {from, to}`, whole UTC days) holds the checkpoints of those
  days and their records, plus any later records of those days not yet checkpointed. Its
  records must be contiguous.
- A **person** export (`scope: {principalRef}`) holds one pseudonym's records; their `seq`
  values have gaps, and every record must carry that `principal_ref`.
- A record's hash covers the canonical record (every field except `hash` and `signature`). The
  `prev_hash` link is checked whenever the previous record is in the file, and against the
  genesis for `seq` 1.

## Published keys

`GET /.well-known/<slug>/ledger-keys.json` returns every key that signed the organisation's
ledger, active and retired:

```json
{
  "keys": [
    {
      "keyId": "<uuid>",
      "algorithm": "ES256",
      "publicKeyPem": "-----BEGIN PUBLIC KEY-----…",
      "status": "active",
      "activatedAt": "<ISO 8601>",
      "retiredAt": null
    }
  ]
}
```

The response may be cached for up to 300 seconds. A verifier that meets a `key_id` missing from
a cached copy should fetch the file again once, bypassing its cache, before reporting the key as
unknown.

## Evidence bundle

A ZIP archive (stored or deflated entries, no ZIP64, no encryption) holding:

- `manifest.json`: `{v: 1, type: "evidence_manifest", tenantId, bundleId, range: {from, to},
generatedAt, files: [{path, sha256, bytes}], verify: {…}, keyId, omitted?}`. `files` lists every
  other entry with the SHA-256 (hex) and size of its uncompressed bytes. `verify` holds the
  platform's own check results as text.
- `manifest.sig`: hex ES256 signature (IEEE P1363) over SHA-256(UTF-8(JCS(manifest))), made with
  the ledger key `keyId`, followed by a newline.
- `ledger/export.json`: a ledger export as above. When the requester's role may not read the
  ledger, the signed manifest lists `"ledger/export.json"` under `omitted`, and the bundle holds
  `ledger/keys.json` (`{tenantId, keys}`) instead.
- Other evidence files (notices, records of processing, rights and erasure records, and so on).
  The verifier checks only their hashes and sizes against the manifest.

The archive must hold exactly `manifest.json`, `manifest.sig` and the listed files: an extra,
missing or changed file fails.
