# Check catalogue — rationale and evidence

Every check returns PASS, FAIL, UNKNOWN (export missing — never treated as OK) or ACCEPTED
(finding covered by an unexpired accepted risk in the profile). Severity drives the verdict:
critical FAIL → DO-NOT-OPEN; UNKNOWN → INCOMPLETE; other FAIL → OPEN-WITH-CAUTION.

| ID | Sev | Dataset | Fails when | Why it matters |
|---|---|---|---|---|
| RG-001 | critical | rfc-destinations | target SID = source SID or target host is a source host | Any program/test in the target can call production. |
| RG-002 | critical | rfc-destinations | trusted = Y and target is source or an unlisted external system | Trusted RFC = logon without password. |
| RG-003 | high | rfc-destinations | stored logon user present on a destination to source | One click from a production logon with production rights. |
| RG-004 | critical | logical-systems | a source logical system name is still defined | BDLS was not run; ALE/IDoc/workflow still think this is production. |
| RG-005 | high | clients | client logical system is a source name, missing, or not an expected target name | Documents route to production partners. |
| RG-006 | high | jobs | periodic job released/scheduled/ready/active and not allowlisted | Production schedule (invoicing, dunning, payments) fires in the target. |
| RG-007 | high | jobs | spool recipient domain not allowlisted, or variant references source SID | Output goes to real customers; production variants select real data. |
| RG-008 | critical | mail-config | active node with external routing under the mail policy | First send run delivers real mail. |
| RG-009 | critical | sost-queue | queued/waiting mail to external domains above threshold | Copied production queue is delivered as soon as mail is activated. |
| RG-010 | critical | partner-profiles (+ RFC join) | partner is a source name, or its RFC destination targets source | IDocs (orders, payments) go to real production partners. |
| RG-011 | high | transport-routes | route imports from/to source, or domain controller = source (non-production target) | Transports can reach production; TMS is controlled by production. |
| RG-012 | medium | printers | device host/spool server is a source host | Real printers print test invoices/labels. |
| RG-013 | high | users-summary | unlocked dialog users without password reset above threshold | Production passwords work in the target (and vice versa if reused). |
| RG-014 | high | clients | client role = Production in a non-production target | Suppresses warnings, misleads downstream tooling and people. |
| RG-015 | medium | change-options | SE06 modifiable in quality/training/production-like target | Direct changes without transport. |
| RG-016 | critical | db-connections | DBCO host is a source host | Target code can read/write the production database directly. |
| RG-017 | medium | logon-groups | logon group/operation mode instance on a source host | Stale topology; logon balancing and batch distribution misbehave. |

## Accepted risks

```json
"acceptedRisks": [
  { "checkId": "RG-012", "match": "OLD_PRINTER", "reason": "Device decommissioned, ticket 123", "expires": "2027-06-30" }
]
```

`match` is an optional case-insensitive substring of the finding evidence. After `expires`
(compared with `--as-of`), the acceptance is void, the finding counts again, and the report
lists it under "Expired accepted risks". Acceptances never turn UNKNOWN into PASS.
