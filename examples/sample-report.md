# SAP Refresh Guard — post-refresh safety report

**Verdict: DO-NOT-OPEN**

7 critical check(s) failed — opening this target can reach production or external parties. Fix and re-export before opening.

- Source: SID-7524AF (HOST-F44E3C, HOST-DBF52E) → Target: SID-91B956 (HOST-0BBA37), environment class: quality
- As of: 2026-12-30 · Tool: sap-refresh-guard 1.0.0 · Anonymised: yes
- Checks: 0 pass, 17 fail (7 critical, 7 high), 0 unknown, 0 accepted-risk

## Checks

| ID | Severity | Status | Check | Transaction |
|---|---|---|---|---|
| RG-001 | critical | FAIL | RFC destination still points at source/production | SM59 |
| RG-002 | critical | FAIL | Trusted RFC relationship to source/production | SM59 / SMT1 |
| RG-003 | high | FAIL | Stored logon user in RFC destination to production | SM59 |
| RG-004 | critical | FAIL | Logical system name still carries source name (BDLS not run) | BDLS |
| RG-005 | high | FAIL | Client logical system does not match target expectation | SCC4 / BD54 |
| RG-006 | high | FAIL | Released periodic background jobs copied from production still scheduled | SM37 / BTCTRNS1 |
| RG-007 | high | FAIL | Job variant or spool recipient still references production/external party | SM37 / SE38 variants |
| RG-008 | critical | FAIL | Mail node active with external routing allowed | SCOT |
| RG-009 | critical | FAIL | Queued SOST mail addressed to external recipients | SOST |
| RG-010 | critical | FAIL | Partner profile port/RFC still routes to production partner | WE20 / WE21 |
| RG-011 | high | FAIL | Transport route or domain controller still involves production | STMS |
| RG-012 | medium | FAIL | Printer/output device points at production spool or host | SPAD |
| RG-013 | high | FAIL | Dialog users unlocked with production passwords not reset | SU01 / SU10 |
| RG-014 | high | FAIL | Client role / change option still production-like | SCC4 |
| RG-015 | medium | FAIL | SE06 system change option set to modifiable in non-development target | SE06 |
| RG-016 | critical | FAIL | Secondary database connection (DBCO) points at source host | DBACOCKPIT / DBCO |
| RG-017 | medium | FAIL | Logon group / operation mode references source hosts | SMLG / RZ12 |

## Findings (evidence)

### RG-001 RFC destination still points at source/production — FAIL (critical, SM59)
- Destination LOGSYS-1E96DE (3) targets host 'HOST-F44E3C' SID 'SID-7524AF' — the source system SID-7524AF.
- Destination BANK_INTERFACE (3) targets host 'HOST-F44E3C' SID 'SID-7524AF' — the source system SID-7524AF.
- Remediation: Repoint or delete inherited RFC destinations in SM59; recreate target-appropriate destinations from the pre-refresh baseline. Test connections only after this passes.

### RG-002 Trusted RFC relationship to source/production — FAIL (critical, SM59 / SMT1)
- Destination LOGSYS-1E96DE is TRUSTED and targets 'HOST-F44E3C' SID 'SID-7524AF' — trusted logon without password from the refreshed target.
- Remediation: Remove trusted-system relationships inherited from production (SMT1/SMT2) unless a documented, approved trust to that exact system is required.

### RG-003 Stored logon user in RFC destination to production — FAIL (high, SM59)
- Destination LOGSYS-1E96DE carries stored logon user 'USER-B4738C' for source host 'HOST-F44E3C' — one click from a production logon.
- Destination BANK_INTERFACE carries stored logon user 'USER-2A17B4' for source host 'HOST-F44E3C' — one click from a production logon.
- Remediation: Clear stored logon data in inherited destinations; issue target-specific technical users with least privilege if a connection is genuinely needed.

### RG-004 Logical system name still carries source name (BDLS not run) — FAIL (critical, BDLS)
- Logical system 'LOGSYS-1E96DE' is still defined — this is a source (SID-7524AF) name; BDLS conversion appears not to have run.
- Logical system 'LOGSYS-99E210' is still defined — this is a source (SID-7524AF) name; BDLS conversion appears not to have run.
- Remediation: Run BDLS to convert source logical system names to the target names in every client, then re-check partner profiles, ALE distribution model and workflow.

### RG-005 Client logical system does not match target expectation — FAIL (high, SCC4 / BD54)
- Client 100 logical system 'LOGSYS-1E96DE' is a source name.
- Client 200 logical system 'LOGSYS-99E210' is a source name.
- Remediation: Assign each client its target logical system in SCC4 (after BDLS); a mismatch breaks ALE/IDoc routing and can send documents to production partners.

### RG-006 Released periodic background jobs copied from production still scheduled — FAIL (high, SM37 / BTCTRNS1)
- Periodic job INVOICE_RUN (RFKORD50) is 'released' — inherited production schedule will fire in the target.
- Periodic job DUNNING_RUN (RFMAHN00) is 'released' — inherited production schedule will fire in the target.
- Remediation: Suspend inherited jobs (BTCTRNS1 / SM37) before opening; release only target-approved jobs from the allowlist after variant/recipient review.

### RG-007 Job variant or spool recipient still references production/external party — FAIL (high, SM37 / SE38 variants)
- Job INVOICE_RUN spool recipient 'user@domain-b671be.invalid' is an external domain not on the allowlist.
- Job INVOICE_RUN variant 'SID-7524AF_MONTHLY' references source SID SID-7524AF.
- Job DUNNING_RUN variant 'SID-7524AF_DUNNING' references source SID SID-7524AF.
- Job OLD_REPORT variant 'SID-7524AF_OLD' references source SID SID-7524AF.
- Remediation: Review variants and spool recipients of every released job; replace production variants/recipients with target-safe values or deschedule the job.

### RG-008 Mail node active with external routing allowed — FAIL (critical, SCOT)
- Mail node SMTP_SID-7524AF is ACTIVE with external routing (default domain '*', external_allowed='Y') under mail policy 'block-external'.
- Remediation: Deactivate the SMTP node in SCOT or restrict its address area to allowlisted test domains before opening; inherited production routing will deliver real mail.

### RG-009 Queued SOST mail addressed to external recipients — FAIL (critical, SOST)
- SOST queue: 42 send request(s) 'waiting' to external recipient 'user@domain-b671be.invalid' (total external queued 59, threshold 0).
- SOST queue: 17 send request(s) 'waiting' to external recipient 'user@domain-b671be.invalid' (total external queued 59, threshold 0).
- Remediation: Delete or hold queued send requests in SOST before activating any mail node; copied production queues will be delivered on first send run.

### RG-010 Partner profile port/RFC still routes to production partner — FAIL (critical, WE20 / WE21)
- Partner LOGSYS-1E96DE (ORDERS) port SID-7524AF_PORT uses RFC destination LOGSYS-1E96DE which targets source host 'HOST-F44E3C'.
- Partner LOGSYS-8B8E47 (PAYEXT) port BANK_PORT uses RFC destination BANK_INTERFACE which targets source host 'HOST-F44E3C'.
- Remediation: Repoint partner profile ports (WE21) and RFC destinations (WE20) to target/test partners; inherited profiles send IDocs to real production partners.

### RG-011 Transport route or domain controller still involves production — FAIL (high, STMS)
- Transport domain controller is SID-7524AF — the source/production system controls this target's TMS domain.
- Transport route SID-7524AF -> SID-91B956 (layer SAP) imports from/to production SID-7524AF.
- Transport domain controller is SID-7524AF — the source/production system controls this target's TMS domain.
- Transport route SID-5B0132 -> SID-7524AF (layer SAP) imports from/to production SID-7524AF.
- Remediation: Restore the target's TMS configuration from the pre-refresh baseline (STMS): domain controller and routes must match the target landscape, not production's.

### RG-012 Printer/output device points at production spool or host — FAIL (medium, SPAD)
- SID-5B0132ice INVOICE_PRINTER prints via host 'HOST-F44E3C' spool server 'HOST-F44E3C' — a source/production host.
- Remediation: Restore target output devices in SPAD from the baseline; inherited devices print production documents (invoices, labels) on real printers.

### RG-013 Dialog users unlocked with production passwords not reset — FAIL (high, SU01 / SU10)
- 2 unlocked dialog user(s) still have un-reset production passwords (threshold 0); sample: USER-08FD5F, USER-F774C0.
- Remediation: Lock inherited dialog users or force a password reset (SU10 mass change) before opening; production passwords must not work in the target. Counts only — never export password values.

### RG-014 Client role / change option still production-like — FAIL (high, SCC4)
- Client 100 role is 'P' (Production) in a quality target; change_option='No changes allowed'.
- Client 200 role is 'P' (Production) in a quality target; change_option='No changes allowed'.
- Remediation: Set the client role to the target class (e.g. Test/Customizing) and change options appropriately in SCC4; a 'Production' role suppresses warnings and misleads every downstream check.

### RG-015 SE06 system change option set to modifiable in non-development target — FAIL (medium, SE06)
- SE06 setting 'SAP namespace' is modifiable in a quality target.
- SE06 setting 'Customer namespace' is modifiable in a quality target.
- Remediation: Set SE06 namespaces/components to 'Not modifiable' in quality/production-like targets; modifiable settings inherited from a copy invite direct changes without transport.

### RG-016 Secondary database connection (DBCO) points at source host — FAIL (critical, DBACOCKPIT / DBCO)
- DB connection SID-7524AF_REPORTING targets database 'SID-7524AF' on source host 'HOST-DBF52E'.
- Remediation: Delete or repoint inherited DBCO connections; a secondary connection to the production database lets target code read/write production data directly.

### RG-017 Logon group / operation mode references source hosts — FAIL (medium, SMLG / RZ12)
- Logon group PUBLIC instance 'SID-7524AF-app01_SID-7524AF_00' is on source host 'HOST-F44E3C'.
- Remediation: Rebuild logon groups and operation-mode assignments (SMLG/RZ12) from target instances only; inherited entries reference hosts that do not belong to this system.

## Pre-open checklist (in order)
1. [critical] (RG-001, SM59) RFC destination still points at source/production — Repoint or delete inherited RFC destinations in SM59; recreate target-appropriate destinations from the pre-refresh baseline. Test connections only after this passes.
2. [critical] (RG-002, SM59 / SMT1) Trusted RFC relationship to source/production — Remove trusted-system relationships inherited from production (SMT1/SMT2) unless a documented, approved trust to that exact system is required.
3. [critical] (RG-004, BDLS) Logical system name still carries source name (BDLS not run) — Run BDLS to convert source logical system names to the target names in every client, then re-check partner profiles, ALE distribution model and workflow.
4. [critical] (RG-008, SCOT) Mail node active with external routing allowed — Deactivate the SMTP node in SCOT or restrict its address area to allowlisted test domains before opening; inherited production routing will deliver real mail.
5. [critical] (RG-009, SOST) Queued SOST mail addressed to external recipients — Delete or hold queued send requests in SOST before activating any mail node; copied production queues will be delivered on first send run.
6. [critical] (RG-010, WE20 / WE21) Partner profile port/RFC still routes to production partner — Repoint partner profile ports (WE21) and RFC destinations (WE20) to target/test partners; inherited profiles send IDocs to real production partners.
7. [critical] (RG-016, DBACOCKPIT / DBCO) Secondary database connection (DBCO) points at source host — Delete or repoint inherited DBCO connections; a secondary connection to the production database lets target code read/write production data directly.
8. [high] (RG-003, SM59) Stored logon user in RFC destination to production — Clear stored logon data in inherited destinations; issue target-specific technical users with least privilege if a connection is genuinely needed.
9. [high] (RG-005, SCC4 / BD54) Client logical system does not match target expectation — Assign each client its target logical system in SCC4 (after BDLS); a mismatch breaks ALE/IDoc routing and can send documents to production partners.
10. [high] (RG-006, SM37 / BTCTRNS1) Released periodic background jobs copied from production still scheduled — Suspend inherited jobs (BTCTRNS1 / SM37) before opening; release only target-approved jobs from the allowlist after variant/recipient review.
11. [high] (RG-007, SM37 / SE38 variants) Job variant or spool recipient still references production/external party — Review variants and spool recipients of every released job; replace production variants/recipients with target-safe values or deschedule the job.
12. [high] (RG-011, STMS) Transport route or domain controller still involves production — Restore the target's TMS configuration from the pre-refresh baseline (STMS): domain controller and routes must match the target landscape, not production's.
13. [high] (RG-013, SU01 / SU10) Dialog users unlocked with production passwords not reset — Lock inherited dialog users or force a password reset (SU10 mass change) before opening; production passwords must not work in the target. Counts only — never export password values.
14. [high] (RG-014, SCC4) Client role / change option still production-like — Set the client role to the target class (e.g. Test/Customizing) and change options appropriately in SCC4; a 'Production' role suppresses warnings and misleads every downstream check.
15. [medium] (RG-012, SPAD) Printer/output SID-5B0132ice points at production spool or host — Restore target output SID-5B0132ices in SPAD from the baseline; inherited SID-5B0132ices print production documents (invoices, labels) on real printers.
16. [medium] (RG-015, SE06) SE06 system change option set to modifiable in non-SID-5B0132elopment target — Set SE06 namespaces/components to 'Not modifiable' in quality/production-like targets; modifiable settings inherited from a copy invite direct changes without transport.
17. [medium] (RG-017, SMLG / RZ12) Logon group / operation mode references source hosts — Rebuild logon groups and operation-mode assignments (SMLG/RZ12) from target instances only; inherited entries reference hosts that do not belong to this system.

## Baseline diff (pre-refresh target vs post-refresh)

14 difference(s): 8 referencing source/production (contamination), 6 baseline configuration item(s) to consider restoring.
- [clients] changed 100 ⚠ references source ↩ restoration candidate: logical_system: 'LOGSYS-D952C3' -> 'LOGSYS-1E96DE'; client_role: 'T' -> 'P'; description: 'Test client' -> 'Production client copied'
- [clients] changed 200 ⚠ references source ↩ restoration candidate: logical_system: 'LOGSYS-224508' -> 'LOGSYS-99E210'; client_role: 'T' -> 'P'; description: 'Test client 200' -> 'Second production client'
- [mailConfig] added SMTP_SID-7524AF: New after refresh: {"node":"SMTP_SID-7524AF","active":"Y","default_domain":"*","external_allowed":"Y"}
- [mailConfig] removed SMTP_SID-91B956 ↩ restoration candidate: In baseline, gone after refresh: {"node":"SMTP_SID-91B956","active":"Y","default_domain":"DOMAIN-4AFD7E","external_allowed":"N"}
- [partners] added LOGSYS-8B8E47 | PAYEXT: New after refresh: {"partner":"LOGSYS-8B8E47","partner_type":"LI","port":"BANK_PORT","rfc_destination":"BANK_INTERFACE","message_type":"PAYEXT"}
- [partners] removed LOGSYS-4344C1 | ORDERS ↩ restoration candidate: In baseline, gone after refresh: {"partner":"LOGSYS-4344C1","partner_type":"LS","port":"SID-5B0132_PORT","rfc_destination":"LOGSYS-4344C1","message_type":"ORDERS"}
- [partners] added LOGSYS-1E96DE | ORDERS ⚠ references source: New after refresh: {"partner":"LOGSYS-1E96DE","partner_type":"LS","port":"SID-7524AF_PORT","rfc_destination":"LOGSYS-1E96DE","message_type":"ORDERS"}
- [printers] added INVOICE_PRINTER ⚠ references source: New after refresh: {"SID-5B0132ice":"INVOICE_PRINTER","host":"HOST-F44E3C","spool_server":"HOST-F44E3C","access_method":"U"}
- [rfc] added BANK_INTERFACE ⚠ references source: New after refresh: {"destination":"BANK_INTERFACE","type":"3","target_host":"HOST-F44E3C","target_sid":"SID-7524AF","trusted":"N","stored_user":"USER-2A17B4","description":"Bank interface copied from SID-7524AF"}
- [rfc] changed LOGSYS-4344C1 ↩ restoration candidate: trusted: 'Y' -> 'N'; description: 'Approved trust to SID-5B0132' -> 'SID-5B0132elopment system'
- [rfc] added LOGSYS-1E96DE ⚠ references source: New after refresh: {"destination":"LOGSYS-1E96DE","type":"3","target_host":"HOST-F44E3C","target_sid":"SID-7524AF","trusted":"Y","stored_user":"USER-B4738C","description":"Inherited production RFC"}
- [transport] added SID-5B0132 | SID-7524AF | SAP ⚠ references source: New after refresh: {"source_system":"SID-5B0132","target_system":"SID-7524AF","layer":"SAP","domain_controller":"SID-7524AF"}
- [transport] removed SID-5B0132 | SID-91B956 | SAP ↩ restoration candidate: In baseline, gone after refresh: {"source_system":"SID-5B0132","target_system":"SID-91B956","layer":"SAP","domain_controller":"SID-5B0132"}
- [transport] added SID-7524AF | SID-91B956 | SAP ⚠ references source: New after refresh: {"source_system":"SID-7524AF","target_system":"SID-91B956","layer":"SAP","domain_controller":"SID-7524AF"}

## Input evidence (SHA-256)

| Dataset | File | Rows | SHA-256 |
|---|---|---|---|
| rfc | rfc-destinations.csv | 4 | fba51e37624402d307be379cccb096cad9a140c6b838276ba8c4bc1f4b03fc49 |
| clients | clients.csv | 2 | ade7bef96039eb9fab0828c919d7c060d34483b69ac54bea3ee3e6b4553912cc |
| logicalSystems | logical-systems.csv | 2 | 8a6f3b96f7355d316fa17c920ae71edf7fa7fda2f04ce9a6a0dbca67c5ac7c38 |
| jobs | jobs.csv | 4 | f07f482c6baa173f78fe3df7fc925167620ee4fa2e047b2360d3e6d87ac54f13 |
| mailConfig | mail-config.csv | 1 | bf0d415eead60e20f70161ea73906d8c3680ad8982776fcd09bc2f39ddee70cf |
| sostQueue | sost-queue.csv | 3 | 063082b9a6e374eacec6652895dc188d539494580b2c3d7721fae91c892bc18a |
| partners | partner-profiles.csv | 2 | 5c6cf89654fa1b3ce43973c772cefa4b8433440aa3ed7f69920a2e256670bb1d |
| transport | transport-routes.csv | 2 | 0d7d14f3760d034499e07eaa91f9111c689f211a75007f1efe856244b0a0bfcc |
| printers | printers.csv | 2 | 2a01ceeeecf96c79dca4f569ecda682ac00b8f5385836c9deae1fde88d5cee7b |
| users | users-summary.csv | 5 | a587ccc13d42fc7507aca4839709b638abf94f33cb21b63b0a6865fafbe512c8 |
| changeOptions | change-options.csv | 2 | 723faa9d585c03a620bb3fa475fc2238acd6a8c76948cb905c8c76b536f53ecf |
| dbConnections | db-connections.csv | 1 | 02310ac3e8e068d86822ef8c9ed33cfc2f3204ed90cd9d6011cd2fe27ce740cc |
| logonGroups | logon-groups.csv | 2 | 5d92a9071bd3f04d4d6229863b8d5468124df7f4f91f06900283ca47f0f23ea0 |

---
Offline analysis of exports only. This tool never connects to SAP and cannot prove a target is safe beyond the exports supplied; missing exports are reported UNKNOWN, never OK. Confirm remediation in the named transactions under your change process.
