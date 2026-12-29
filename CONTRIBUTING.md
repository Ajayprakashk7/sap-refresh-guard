# Contributing

Thanks for helping make system copies safer.

## Ground rules

- **Offline and read-only.** No SAP connections, no network calls, no credentials — ever.
  Checks work only on exported CSV/JSON evidence.
- **Fictional fixtures only.** Never commit real SIDs, hostnames, users, customer data or
  employer/client exports. Use `PRD`/`QAS`/`DEV` and `example.com`-style names.
- **Fail closed.** Missing evidence is UNKNOWN, never PASS. New checks must follow this.
- **Zero runtime dependencies.** Dev dependencies are TypeScript and `@types/node` only.
- Every check needs: severity, row-level evidence, remediation, transaction, a test that
  fails it, and a test (or fixture row) that passes it.

## Development

```bash
npm install
npm test        # builds, then runs node:test suites in test/
npm run example # regenerates examples/sample-report.* from the fictional fixture
```

Node ≥ 20. TypeScript strict mode. Keep modules small: `types`, `csv`, `loader`, `engine`,
`report`, `anonymise`, `cli`, `index`.

## Adding a check

1. Add the dataset to `src/loader.ts` if it is new (file base name, export source, columns).
2. Add the check to `CHECKS` in `src/engine.ts` with the next `RG-nnn` id.
3. Add fictional rows to `examples/do-not-open/` (failing) and `examples/clean/` (passing),
   or explain why not.
4. Add tests in `test/guard.test.mjs`; update README catalogue and `docs/checks.md`.
5. Run `npm test` and `npm run example`; commit regenerated sample reports if they changed.

## Pull requests

Small, focused PRs with a clear description and test evidence. By contributing you agree your
work is licensed under the MIT licence of this project.
