# Contributing

Thank you for helping. This repository is published from the OptSorted platform's source, where
the verifier is developed alongside the code that writes the ledger. We review issues and pull
requests here and carry accepted changes across, so a merged change may arrive in a later sync
commit rather than as your own commit.

- **Bugs and questions:** open an issue. For a security issue, email security@optsorted.com
  instead (see [SECURITY.md](SECURITY.md)).
- **Changes:** keep them small and include a test. The verifier must stay free of runtime
  dependencies (Node.js standard library only).
- **Format changes** are out of scope here: the record format is fixed by [SPEC.md](SPEC.md).

Before you open a pull request:

```bash
pnpm install
pnpm typecheck
pnpm test
```

By contributing you agree that your contribution is licensed under Apache-2.0.
