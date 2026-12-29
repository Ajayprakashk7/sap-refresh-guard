# SAP Refresh Guard — post-refresh safety report

**Verdict: SAFE-TO-OPEN**

All checks passed on complete evidence. Open under normal change control; this tool does not replace your post-copy runbook sign-off.

- Source: SID-7524AF (HOST-F44E3C, HOST-DBF52E) → Target: SID-91B956 (HOST-0BBA37), environment class: quality
- As of: 2026-12-30 · Tool: sap-refresh-guard 1.0.0 · Anonymised: yes
- Checks: 17 pass, 0 fail (0 critical, 0 high), 0 unknown, 0 accepted-risk

## Checks

| ID | Severity | Status | Check | Transaction |
|---|---|---|---|---|
| RG-001 | critical | PASS | RFC destination still points at source/production | SM59 |
| RG-002 | critical | PASS | Trusted RFC relationship to source/production | SM59 / SMT1 |
| RG-003 | high | PASS | Stored logon user in RFC destination to production | SM59 |
| RG-004 | critical | PASS | Logical system name still carries source name (BDLS not run) | BDLS |
| RG-005 | high | PASS | Client logical system does not match target expectation | SCC4 / BD54 |
| RG-006 | high | PASS | Released periodic background jobs copied from production still scheduled | SM37 / BTCTRNS1 |
| RG-007 | high | PASS | Job variant or spool recipient still references production/external party | SM37 / SE38 variants |
| RG-008 | critical | PASS | Mail node active with external routing allowed | SCOT |
| RG-009 | critical | PASS | Queued SOST mail addressed to external recipients | SOST |
| RG-010 | critical | PASS | Partner profile port/RFC still routes to production partner | WE20 / WE21 |
| RG-011 | high | PASS | Transport route or domain controller still involves production | STMS |
| RG-012 | medium | PASS | Printer/output device points at production spool or host | SPAD |
| RG-013 | high | PASS | Dialog users unlocked with production passwords not reset | SU01 / SU10 |
| RG-014 | high | PASS | Client role / change option still production-like | SCC4 |
| RG-015 | medium | PASS | SE06 system change option set to modifiable in non-development target | SE06 |
| RG-016 | critical | PASS | Secondary database connection (DBCO) points at source host | DBACOCKPIT / DBCO |
| RG-017 | medium | PASS | Logon group / operation mode references source hosts | SMLG / RZ12 |

## Findings (evidence)

## Pre-open checklist (in order)
- Nothing outstanding. Open under normal change control.

## Input evidence (SHA-256)

| Dataset | File | Rows | SHA-256 |
|---|---|---|---|
| rfc | rfc-destinations.csv | 2 | 6ae880d7d04374bb643bb3d5879447e3ee7158c8a239d98b33df8d1adb417575 |
| clients | clients.csv | 2 | 0953796a79ec085ed2fbab652f2cb42907a5d1739c2d28d94b1730d5c9f7df80 |
| logicalSystems | logical-systems.csv | 2 | 6caa5a952dfcc82bee164a19e435adc07267dcb02ead1762527e82acf2dd4e48 |
| jobs | jobs.csv | 3 | d3bbd6ddaa5dc5656e628c4881bd393e8845ed51a4255afb82c049124396e310 |
| mailConfig | mail-config.csv | 1 | 676fe915117b23a614bca17d9ccb63327d2d305ff496bd384ace017f3c43b25b |
| sostQueue | sost-queue.csv | 1 | d239670cd84e22a2352adc7bb9f171e2a6d12cb5d44150adb82176739896a912 |
| partners | partner-profiles.csv | 1 | 854239c1656e673b8913c7f2ce1e17852a0ca91845441ad40f35563906102c7f |
| transport | transport-routes.csv | 1 | f2260520a4b540cf603dd40f6325eb9ae921fd131dfb27e9ed89a9a1f01b69b9 |
| printers | printers.csv | 1 | 2131ff9a7c81151019e9ebfd76bc75e345e8c1b2a59abe60cce61331cb0cbb38 |
| users | users-summary.csv | 3 | 0b42446de28c7c789c6d50d1591be306b8157c8ea4f1e989323134af2fc87b2c |
| changeOptions | change-options.csv | 2 | 3b84c31a9453503523f4c09b331eee7b4ce4aed8e04f85be2b4b83ba998016c7 |
| dbConnections | db-connections.csv | 1 | 2161588b756afa1316e9189bed8edc57fe70cd6d3cf0d42078286f8221bb0708 |
| logonGroups | logon-groups.csv | 1 | 55816123fc0c849f77b936e542695e67e1901d7f9ccf53c7b2b48db0b2652bb8 |

---
Offline analysis of exports only. This tool never connects to SAP and cannot prove a target is safe beyond the exports supplied; missing exports are reported UNKNOWN, never OK. Confirm remediation in the named transactions under your change process.
