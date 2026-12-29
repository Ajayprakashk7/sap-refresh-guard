# Security policy

## Reporting a vulnerability

Please report security issues privately via GitHub Security Advisories on this repository
("Report a vulnerability"), rather than a public issue. Include a minimal fictional
reproduction — never real landscape exports, SIDs, hostnames or user data.

## Scope and design guarantees

- The tool is offline and read-only: it makes no network calls and never connects to SAP.
- It has zero runtime dependencies, reducing supply-chain surface.
- It must never ingest password values, hashes or credentials; exports contain flags and
  counts only. A report that leaks such data because a user exported it is out of scope,
  but please still tell us if the tool echoes unexpected columns.
- `--anonymise` replaces SIDs/hosts/users/domains with one-way stable hash tokens. If you
  find a path where a sensitive value survives anonymisation, that is a security bug —
  please report it.

## Supported versions

Only the latest release is supported with security fixes.
