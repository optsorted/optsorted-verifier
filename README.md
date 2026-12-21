# OptSorted verifier

Check an organisation's consent ledger, or an evidence bundle it gave you, on your own computer.
You don't need an account, network access (unless you fetch the keys by URL) or any trust in us.

Organisations that use OptSorted record every consent event (given, withdrawn, renewed and so on)
in an append-only ledger. Each record is hashed, chained to the one before it and signed. Once a
day, a signed checkpoint seals that day's records. This tool recomputes all of that from the
file you hold and tells you whether it still matches.

Requires Node.js 24 or later. It has no runtime dependencies, only the Node standard library.

## What it checks

`verify-ledger` checks a **ledger export** (a JSON file):

- each record's hash, recomputed from its fields, so any edited field is caught;
- each record's ES256 signature, made with the organisation's signing key;
- the chain: each record points to the hash of the one before it, and the first record points to
  a fixed starting value for that organisation. In a date-range export no record may be missing
  between the first and the last;
- each daily checkpoint: its signature, that every record it covers is in the file, the Merkle
  root of those records, and the last record's hash.

`verify-bundle` checks an **evidence bundle** (a ZIP file):

- the signature on `manifest.json` (in `manifest.sig`);
- that the archive holds exactly the files the manifest lists, each with the listed SHA-256 and
  size, so nothing was changed, removed or added;
- the ledger export inside it (`ledger/export.json`), with every check above.

A pass shows that every record and checkpoint in the file is genuine and correctly linked. It
cannot show that nothing was left out of a file that never contained it. Daily checkpoints narrow
that gap, because a checkpoint covers every record of its day.

## Install

Run it without installing:

```bash
npx -p @optsorted/verifier verify-ledger export.json --keys ledger-keys.json
npx -p @optsorted/verifier verify-bundle bundle.zip --keys ledger-keys.json
```

Or install it globally:

```bash
npm install -g @optsorted/verifier
```

From source:

```bash
git clone https://github.com/optsorted/optsorted-verifier.git
cd optsorted-verifier
pnpm install   # or: npm install
pnpm build     # or: npm run build
node dist/cli.js samples/ledger-export.json --keys samples/ledger-keys.json
```

## Usage

```bash
verify-ledger <export.json> [--keys <file|url>]
verify-bundle <bundle.zip>  [--keys <file|url>]
```

Try it on the [samples](samples/README.md):

```console
$ verify-ledger samples/ledger-export.json --keys samples/ledger-keys.json
OK 7 records, 2 checkpoints
$ verify-ledger samples/ledger-export-tampered.json --keys samples/ledger-keys.json
BROKEN record seq 3 (hash)
$ verify-bundle samples/evidence-bundle.zip --keys samples/ledger-keys.json
OK 3 files, 7 records, 2 checkpoints
```

A failure names the first thing that does not verify and why, for example
`record seq 3 (hash)`, `record seq 5 (signature)`, `record seq 4 (gap)`,
`checkpoint 2026-11-02 (merkle_root)` or `ledger/export.json (hash)`.

### Exit codes

| Code | Meaning                                                                  |
| ---- | ------------------------------------------------------------------------ |
| 0    | OK, checked against the keys you passed with `--keys`                    |
| 1    | BROKEN: something does not verify (the output says what)                 |
| 2    | Usage error, or the file could not be read or is not an export or bundle |
| 3    | OK, but only against the keys inside the file itself                     |

### Why `--keys` matters

An export or bundle carries the public keys that signed it. Without `--keys`, the tool checks the
file against those embedded keys. That shows the file is internally consistent, but anyone could
build a consistent file signed with a key of their own. So a pass without `--keys` prints
`OK (keys from the file itself, not checked against published keys) …` and exits **3**, not 0.

To check that the organisation itself signed the file, pass the keys it publishes:

```bash
verify-ledger export.json --keys https://<host>/.well-known/<slug>/ledger-keys.json
```

or a copy of that file you saved earlier. `<host>` is the address of the organisation's
OptSorted service and `<slug>` is its public name there (the same name as in its public rights
page address, `/p/<slug>`). The file lists every key the organisation has used, including
retired ones, so old records still verify after a key rotation. Keys must come over `https`
(plain `http` is accepted only for `localhost`), and only ES256 (P-256) keys are used.

### Where to get the files

- **Ledger export:** an owner, DPO or auditor of the organisation downloads it from the admin
  console, or with an API key that has the `ledger:read` scope:
  `GET /api/v1/ledger/export?from=YYYY-MM-DD&to=YYYY-MM-DD` (whole UTC days), or
  `?principalId=<id>` for one person's records. If you are not the organisation, ask it for one.
- **Evidence bundle:** requested in the admin console or with `POST /api/v1/evidence-bundle`
  (scope `evidence:read`), then downloaded when ready. A bundle requested by a role that may not
  read the ledger carries the public keys instead of the export; `verify-bundle` then prints
  `OK <n> files, ledger export omitted`.
- **Public keys:** `https://<host>/.well-known/<slug>/ledger-keys.json`, as above.

## Use it as a library

```ts
import { verifyExport } from '@optsorted/verifier';
import { verifyBundle } from '@optsorted/verifier/bundle';

const result = verifyExport(JSON.parse(exportText), publishedKeys);
// { ok: true, records, checkpoints } or { ok: false, records, failure }
```

`verifyExport` throws when the input is not a v1 ledger export. `verifyBundle` takes the ZIP as
a `Buffer` and returns `{ ok: false, failure }` for anything it cannot read.

## Record format

[SPEC.md](SPEC.md) describes the export, the canonical record, the hash, the signature, the
checkpoints and the bundle manifest, with test vectors, so you can write your own verifier in
another language. In short: each record is canonicalised with RFC 8785 (JCS), hashed with
SHA-256 together with the previous record's hash, and signed with ECDSA P-256 (ES256).

## Security

Please report security issues privately to **security@optsorted.com**, not in a public issue.
See [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
