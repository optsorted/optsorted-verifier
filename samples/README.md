# Samples

Synthetic files for trying the verifier: a made-up organisation, made-up ids, and pseudonyms
derived from `example.test` labels. They hold no personal data. The private keys that signed
them were thrown away when the files were made.

| File                          | What it is                                                                                                                           | Expected result with `--keys ledger-keys.json` |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------- |
| `ledger-export.json`          | A ledger export: 7 records over three days, 2 daily checkpoints, signed by two keys (the first was retired, as after a key rotation) | `OK 7 records, 2 checkpoints`, exit 0          |
| `ledger-export-tampered.json` | The same export with record 3's `event` changed from `withdrawn` to `given` after signing                                            | `BROKEN record seq 3 (hash)`, exit 1           |
| `evidence-bundle.zip`         | An evidence bundle holding that export, its verify result and a README, with a signed manifest                                       | `OK 3 files, 7 records, 2 checkpoints`, exit 0 |
| `ledger-keys.json`            | The public keys, in the shape an organisation publishes at `/.well-known/<slug>/ledger-keys.json`                                    | (input for `--keys`)                           |

Without `--keys`, the valid files print `OK (keys from the file itself, …)` and exit 3.
