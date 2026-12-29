# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-30

### Added

- Offline post-refresh safety analyser for SAP system copies: 17 checks (RG-001…RG-017)
  covering RFC destinations/trust/stored logons, logical systems and BDLS, client role and
  logical system, released periodic jobs and variants/recipients, SCOT mail nodes, SOST
  queues, partner profiles, transport routes/domain controller, printers, unlocked dialog
  users with un-reset passwords, SE06 change options, DBCO connections and logon groups.
- Verdicts SAFE-TO-OPEN / OPEN-WITH-CAUTION / DO-NOT-OPEN / INCOMPLETE; missing exports are
  UNKNOWN and never silently OK.
- CSV (comma/semicolon/tab auto-detect, BOM, CRLF, quoted fields) and JSON export loading
  for 13 documented datasets, plus a refresh profile JSON with policies, thresholds,
  allowlists and accepted risks with expiry.
- Markdown/HTML/JSON evidence reports with SHA-256 input hashes and a severity-ordered
  pre-open checklist; stable-hash anonymiser; baseline diff with contamination and
  restoration-candidate flags; deterministic `--as-of`; CI `--fail-on` exit codes.
- Fictional DO-NOT-OPEN and clean SAFE-TO-OPEN fixtures with generated sample reports,
  Agent Skill wrapper, docs and tests.
