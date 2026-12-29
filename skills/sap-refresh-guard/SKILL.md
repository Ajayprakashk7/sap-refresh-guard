---
name: sap-refresh-guard
description: Offline post-refresh safety check for SAP system copies from CSV/JSON exports. Use after a system copy/refresh (e.g. PRD to QAS) to decide whether the target is safe to open. Read-only; never connects to SAP.
---

# SAP Refresh Guard runbook

Use when asked whether a refreshed SAP target is safe to open, what post-copy
post-processing is still outstanding, or to produce refresh evidence for a change record.

## Rules (non-negotiable)

1. **Read-only and offline.** Never connect to SAP, never change configuration, never edit
   exports to make results look better. Remediation is done by humans in the named
   transactions under change control.
2. **No secrets in exports.** User data is flags/counts only — never password values or
   hashes; RFC/DBCO data is host/user names only, never credentials.
3. **UNKNOWN stays UNKNOWN.** A missing export means "collect it and re-run", never an
   assumed pass. INCOMPLETE is not SAFE-TO-OPEN.
4. **Anonymise before sharing** reports outside the owning team (`--anonymise`).
5. **Profile is code.** Source hosts/logical systems must be complete, including aliases;
   flag a thin profile as a finding in itself.

## Steps

1. Collect exports per `sap-refresh-guard schemas`: rfc-destinations, clients,
   logical-systems, jobs, mail-config, sost-queue, partner-profiles, transport-routes,
   printers, users-summary, change-options, db-connections, logon-groups, plus
   `profile.json`. If pre-refresh baseline exports exist, keep them in a separate folder.
2. Run:
   `sap-refresh-guard analyze <exports> --baseline <baseline> --anonymise --out <evidence>`
   (from source: `node dist/cli.js analyze ...`; the package is not on npm.)
3. Report, in this order: verdict and reason; critical failures with evidence; UNKNOWN
   checks and exactly which export is missing; the severity-ordered pre-open checklist with
   transactions; baseline-diff contamination and restoration candidates; expired accepted risks.
4. Never recommend opening the target on DO-NOT-OPEN or INCOMPLETE. On OPEN-WITH-CAUTION,
   list each residual failure and ask for fix-or-accept (with expiry) per item.
5. Keep the Markdown/HTML/JSON report with input SHA-256 hashes as the evidence pack, and
   re-run after remediation on fresh exports — do not hand-edit verdicts.
