# Usage — refresh weekend workflow

## Before the copy (baseline)

Export the same datasets from the **target as it is today** into `baseline/` and keep them.
After the refresh, `--baseline baseline/` produces the diff: added/removed/changed rows,
entries referencing the source system (contamination), and baseline configuration rows that
changed or vanished (restoration candidates — the list your post-processing should restore).

## After the copy, before opening

1. Keep the target closed: no dialog users, batch suspended, mail node inactive.
2. Export all datasets from the target (see README table / `node dist/cli.js schemas`).
3. Write/review `profile.json` — source hosts and logical systems must be complete,
   including aliases. Review it like code; a missing source host hides findings.
4. Run:
   ```bash
   node dist/cli.js analyze ./exports --baseline ./baseline --out ./evidence --anonymise
   ```
5. Work the pre-open checklist top-down (critical first). Fix in the named transaction.
6. Re-export the affected datasets and re-run. Repeat until SAFE-TO-OPEN, or record
   accepted risks with reasons and expiry dates for anything consciously left.
7. Attach the report (with input SHA-256 hashes) to the change record as evidence.

## CI / pipeline gate

```bash
node dist/cli.js analyze ./exports --fail-on incomplete --out ./evidence
# exit 0: SAFE-TO-OPEN or OPEN-WITH-CAUTION
# exit 1: INCOMPLETE or DO-NOT-OPEN  -> fail the pipeline step
# exit 2: usage/input error
```

Use `--as-of YYYY-MM-DD` in tests and audits for deterministic accepted-risk expiry.

## Anonymisation

`--anonymise` replaces SIDs, hosts, logical systems, users and mail domains with stable
SHA-256-derived tokens (e.g. `SID-7524AF`, `HOST-F44E3C`). The same value always maps to the
same token, so anonymised reports from successive runs stay comparable. Tokens are one-way;
keep the non-anonymised report inside the owning team.

## What this tool does not do

It never connects to SAP, never changes configuration, and never sees passwords. It checks
the exports you give it — application-level post-copy tasks (number ranges, payment media,
EDI partner agreements, workflow) still belong in your functional runbook.
