# Changelog

## 0.1.0

First public release. The API and command output may change before 1.0.0.

- `verify-ledger`: checks a ledger export's record hashes, ES256 signatures, chain links and
  daily checkpoints (signature, Merkle root, chain head).
- `verify-bundle`: checks an evidence bundle's signed manifest, every file's SHA-256 and size,
  and the ledger export inside it.
- `--keys <file|url>` checks against the organisation's published keys. A pass without `--keys`
  exits 3, not 0, because the file's own keys prove only that it is self-consistent.
- Hardened for hostile input: output escapes control and bidi characters, a bundle may not
  inflate past 1 GiB, only ES256 (P-256) keys are used, and keys by URL need `https` (plain
  `http` only for `localhost`).
- Samples (`samples/`) and the format specification (`SPEC.md`).
