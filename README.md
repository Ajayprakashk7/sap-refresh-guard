# sap-refresh-guard

![sap-refresh-guard](assets/readme-banner.png)

[![CI](https://github.com/Ajayprakashk7/sap-refresh-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Ajayprakashk7/sap-refresh-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Offline post-refresh safety checker for SAP system copies.** After a system copy/refresh
(e.g. PRD → QAS), the target silently inherits production RFC destinations, logical system
names, released background jobs, mail/SOST routing, partner profiles, transport routes,
printers and user passwords. Open it too early and it can e-mail real customers, print real
invoices, send IDocs to real partners, or update production.

`sap-refresh-guard` analyses a folder of CSV/JSON exports from the refreshed target — plus a
small refresh profile describing source and target — and produces an evidence report with one
verdict: **SAFE-TO-OPEN**, **OPEN-WITH-CAUTION**, **DO-NOT-OPEN**, or **INCOMPLETE**
(missing exports are UNKNOWN, never silently OK).

- **Offline and read-only.** It never connects to SAP. Zero runtime dependencies. Node ≥ 20.
- **17 checks**, each with severity, row-level evidence, remediation and the SAP transaction to fix it in.
- **Baseline diff:** compare pre-refresh target exports with post-refresh exports — what changed,
  what references production (contamination), and what baseline configuration should be restored.
- **Evidence-grade output:** Markdown/HTML/JSON reports with SHA-256 of every input file,
  a severity-ordered pre-open checklist, deterministic `--as-of` dating, and a stable-hash
  anonymiser (`--anonymise`) so reports can be shared outside the Basis team.
- **CI-friendly:** `--fail-on caution|incomplete|do-not-open` exit codes for refresh pipelines.
- **Accepted risks with expiry:** allowlist a known finding with a reason and an expiry date;
  when it expires, the finding counts again.

## Sample output (real run on the bundled fictional fixture)

```console
$ node dist/cli.js analyze examples/do-not-open --baseline examples/baseline-qas --as-of 2026-12-30 --out /tmp/srg-readme --name sample --fail-on never
Verdict: DO-NOT-OPEN — 7 critical check(s) failed — opening this target can reach production or external parties. Fix and re-export before opening.
Checks: 0 pass, 17 fail (7 critical), 0 unknown, 0 accepted-risk. Reports written to /tmp/srg-readme/sample.{md,html,json}

$ node dist/cli.js analyze examples/clean --as-of 2026-12-30 --out /tmp/srg-readme --name clean --fail-on never
Verdict: SAFE-TO-OPEN — All checks passed on complete evidence. Open under normal change control; this tool does not replace your post-copy runbook sign-off.
Checks: 17 pass, 0 fail (0 critical), 0 unknown, 0 accepted-risk. Reports written to /tmp/srg-readme/clean.{md,html,json}
```

The fictional `examples/do-not-open/` fixture is a PRD → QAS refresh where BDLS was never run,
the SMTP node is live with a copied SOST queue, invoice/dunning jobs are released, and RFC,
partner, DBCO and transport configuration all still point at production. The generated,
anonymised report is in [`examples/sample-report.md`](examples/sample-report.md)
(also `.html`/`.json`); the clean counterpart is `examples/clean-report.*`.

## Quick start (<60 seconds, from source)

This package is **not published to npm** — there is no `npx sap-refresh-guard`. Build from source:

```bash
git clone https://github.com/Ajayprakashk7/sap-refresh-guard.git
cd sap-refresh-guard
npm install        # dev dependencies only (TypeScript); runtime has zero dependencies
npm run build
node dist/cli.js analyze examples/do-not-open --baseline examples/baseline-qas --as-of 2026-12-30 --out /tmp/srg-readme --name sample --fail-on never
# Verdict: DO-NOT-OPEN (see Sample output above)
```

## Usage

1. Export the datasets below from the refreshed target (before opening it to users) into one folder.
   SAP ALV exports work as-is: comma, semicolon or tab delimiters are auto-detected, as are
   BOM/CRLF and quoted fields. JSON arrays of row objects are also accepted.
2. Write `profile.json` in that folder describing source, target and policy.
3. Run the analyser; work the pre-open checklist; re-export and re-run until SAFE-TO-OPEN
   (or formally accept residual risks with an expiry).

```bash
node dist/cli.js schemas    # exact file names, columns and export sources
node dist/cli.js analyze ./qas-exports --baseline ./qas-baseline --anonymise --out ./evidence
echo $?                     # 1 if verdict is DO-NOT-OPEN (default --fail-on), 2 on input error
```

### Inputs and where to export them

| File | Export source | Columns |
|---|---|---|
| `rfc-destinations.csv` | SM59 / RFCDES (trusted flag, stored logon **user name only**) | destination, type, target_host, target_sid, trusted, stored_user, description |
| `clients.csv` | SCC4 / T000 | client, logical_system, client_role, change_option, description |
| `logical-systems.csv` | BD54 / TBDLS | logical_system, description |
| `jobs.csv` | SM37 / TBTCP | job_name, status, periodic, program, variant, recipient, created_by |
| `mail-config.csv` | SCOT | node, active, default_domain, external_allowed |
| `sost-queue.csv` | SOST summary | recipient, status, count |
| `partner-profiles.csv` | WE20 / EDPP1 (+ port) | partner, partner_type, port, rfc_destination, message_type |
| `transport-routes.csv` | STMS / TMS summary | source_system, target_system, layer, domain_controller |
| `printers.csv` | SPAD / TSP03 | device, host, spool_server, access_method |
| `users-summary.csv` | SU01 / USR02 summary (**never** password values or hashes) | user, user_type, locked, password_reset |
| `change-options.csv` | SE06 | setting, modifiable |
| `db-connections.csv` | DBACOCKPIT / DBCO (host only, no credentials) | connection, db_host, db_name |
| `logon-groups.csv` | SMLG / RZ12 | group, host, instance |
| `profile.json` | You write it | source/target SID, hosts, logical systems, environment class, allowed hosts/domains, mail & job policy, thresholds, accepted risks |

A missing file makes its checks UNKNOWN and the verdict INCOMPLETE (unless a critical failure
already forces DO-NOT-OPEN). Partial evidence can never produce SAFE-TO-OPEN.

### Profile example

```json
{
  "source": { "sid": "PRD", "hosts": ["prd-app01.example.com"], "logicalSystems": ["PRDCLNT100"] },
  "target": { "sid": "QAS", "hosts": ["qas-app01.example.com"], "logicalSystems": ["QASCLNT100"] },
  "environmentClass": "quality",
  "allowedExternalHosts": ["dev-app01.example.com"],
  "allowedMailDomains": ["example.com", "test.example.com"],
  "mailPolicy": "block-external",
  "jobPolicy": "no-released",
  "allowedJobs": ["QAS_HOUSEKEEPING"],
  "thresholds": { "maxUnlockedDialogUsersNotReset": 0, "maxQueuedExternalMail": 0 },
  "acceptedRisks": [
    { "checkId": "RG-012", "match": "OLD_PRINTER", "reason": "Device decommissioned, ticket 123", "expires": "2027-06-30" }
  ]
}
```

## Check catalogue

| ID | Severity | Check | Fix in |
|---|---|---|---|
| RG-001 | critical | RFC destination still points at source/production | SM59 |
| RG-002 | critical | Trusted RFC relationship to source/production | SM59 / SMT1 |
| RG-003 | high | Stored logon user in RFC destination to production | SM59 |
| RG-004 | critical | Logical system name still carries source name (BDLS not run) | BDLS |
| RG-005 | high | Client logical system does not match target expectation | SCC4 / BD54 |
| RG-006 | high | Released periodic background jobs copied from production still scheduled | SM37 / BTCTRNS1 |
| RG-007 | high | Job variant or spool recipient still references production/external party | SM37 / SE38 variants |
| RG-008 | critical | Mail node active with external routing allowed | SCOT |
| RG-009 | critical | Queued SOST mail addressed to external recipients | SOST |
| RG-010 | critical | Partner profile port/RFC still routes to production partner | WE20 / WE21 |
| RG-011 | high | Transport route or domain controller still involves production | STMS |
| RG-012 | medium | Printer/output device points at production spool or host | SPAD |
| RG-013 | high | Dialog users unlocked with production passwords not reset | SU01 / SU10 |
| RG-014 | high | Client role / change option still production-like | SCC4 |
| RG-015 | medium | SE06 system change option set to modifiable in non-development target | SE06 |
| RG-016 | critical | Secondary database connection (DBCO) points at source host | DBACOCKPIT / DBCO |
| RG-017 | medium | Logon group / operation mode references source hosts | SMLG / RZ12 |

Verdict logic: any critical failure → **DO-NOT-OPEN**; otherwise any UNKNOWN → **INCOMPLETE**;
otherwise any failure → **OPEN-WITH-CAUTION**; otherwise **SAFE-TO-OPEN**.
Details per check: [`docs/checks.md`](docs/checks.md). Workflow and CI: [`docs/usage.md`](docs/usage.md).

## Library use

```ts
import { analyze, loadExports, loadProfile, renderMarkdown } from "sap-refresh-guard";

const result = analyze(loadProfile("exports/profile.json"), loadExports("exports"), { asOf: "2026-12-30" });
console.log(result.verdict);
console.log(renderMarkdown(result));
```

## Why not a checklist or SAP LaMa?

Post-copy checklists (community guides, internal runbooks) are only as good as the person
ticking them at 3 a.m.; they produce no evidence and cannot prove a step was checked against
the actual configuration. SAP Landscape Management (LaMa) automates system copy and
post-processing well, but it is commercial, needs landscape integration, and is aimed at
orchestrating the copy — not at producing an independent, offline, hash-stamped evidence pack
that a second pair of eyes (or an auditor, or CI) can verify. This tool fills that gap: it
checks the exports you already can produce, from any copy method (homogeneous/heterogeneous,
backup/restore, storage snapshot), and fails closed when evidence is missing. It complements
LaMa and your runbook; it does not replace either.

## Limitations

- It only knows what your exports and profile tell it. A wrong profile (missing source host,
  wrong logical system list) can hide findings; review the profile like code.
- Host matching is by name as exported; DNS aliases/CNAMEs to production hosts are not resolved
  (offline by design). List every source host name/alias in the profile.
- It checks configuration, not data: application-level settings (e.g. payment runs, EDI
  condition records, workflow agents) still need functional post-copy checks.
- `users-summary` relies on your password-reset flag; the tool never sees password values.
- SAFE-TO-OPEN means "no inherited-production evidence in these exports", not a guarantee.
  Keep human sign-off in your change process.

## Safety

Read-only and offline: no SAP connection, no network calls, no writes outside `--out`.
Never put password values, hashes or credentials in exports. Use `--anonymise` before sharing
reports outside the owning team. Fixtures in this repo are entirely fictional.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [ISSUES.md](ISSUES.md) for starter issues, or pick a [good first issue](https://github.com/Ajayprakashk7/sap-refresh-guard/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).
Security reports: [SECURITY.md](SECURITY.md).

## Licence

MIT © Ajay Prakash. Not affiliated with SAP SE. SAP, and other SAP product names, are
trademarks of SAP SE; transaction codes are referenced for interoperability documentation only.
