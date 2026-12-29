import type { AnalysisResult, CheckResult, DiffEntry, Finding, LoadedDataset, RefreshProfile, Row, Severity, Verdict } from "./types.js";
import { DATASETS } from "./loader.js";
import { VERSION } from "./version.js";

const lc = (s: string | undefined) => (s ?? "").trim().toLowerCase();
const truthy = (s: string | undefined) => ["y", "yes", "true", "1", "x", "active", "modifiable"].includes(lc(s));

interface Ctx {
  profile: RefreshProfile;
  data: Map<string, LoadedDataset>;
  asOf: string;
  sourceHosts: Set<string>;
  targetHosts: Set<string>;
  allowedHosts: Set<string>;
  sourceLogical: Set<string>;
  allowedDomains: Set<string>;
}

function hostOf(value: string): string {
  return lc(value).replace(/^[a-z]+:\/\//, "").split(/[/:]/)[0];
}
function isSourceHost(ctx: Ctx, value: string): boolean {
  const h = hostOf(value);
  return h !== "" && (ctx.sourceHosts.has(h) || [...ctx.sourceHosts].some((s) => h === s || h.startsWith(s + ".")));
}
function isAllowedHost(ctx: Ctx, value: string): boolean {
  const h = hostOf(value);
  return ctx.targetHosts.has(h) || ctx.allowedHosts.has(h);
}
function domainOf(recipient: string): string {
  const at = recipient.lastIndexOf("@");
  return at >= 0 ? lc(recipient.slice(at + 1)) : "";
}
function isExternalDomain(ctx: Ctx, domain: string): boolean {
  return domain !== "" && !ctx.allowedDomains.has(domain);
}

interface CheckDef {
  id: string; title: string; severity: Severity; transaction: string; remediation: string; dataset: string;
  run: (ctx: Ctx, rows: Row[]) => Finding[];
}

const f = (evidence: string): Finding => ({ evidence });

export const CHECKS: CheckDef[] = [
  {
    id: "RG-001", title: "RFC destination still points at source/production", severity: "critical", transaction: "SM59",
    remediation: "Repoint or delete inherited RFC destinations in SM59; recreate target-appropriate destinations from the pre-refresh baseline. Test connections only after this passes.",
    dataset: "rfc",
    run: (ctx, rows) => rows
      .filter((r) => lc(r.target_sid) === lc(ctx.profile.source.sid) || isSourceHost(ctx, r.target_host))
      .map((r) => f(`Destination ${r.destination} (${r.type || "?"}) targets host '${r.target_host}' SID '${r.target_sid || "?"}' — the source system ${ctx.profile.source.sid}.`)),
  },
  {
    id: "RG-002", title: "Trusted RFC relationship to source/production", severity: "critical", transaction: "SM59 / SMT1",
    remediation: "Remove trusted-system relationships inherited from production (SMT1/SMT2) unless a documented, approved trust to that exact system is required.",
    dataset: "rfc",
    run: (ctx, rows) => rows
      .filter((r) => truthy(r.trusted) && (lc(r.target_sid) === lc(ctx.profile.source.sid) || isSourceHost(ctx, r.target_host) || (!isAllowedHost(ctx, r.target_host) && lc(r.target_sid) !== lc(ctx.profile.target.sid))))
      .map((r) => f(`Destination ${r.destination} is TRUSTED and targets '${r.target_host}' SID '${r.target_sid || "?"}' — trusted logon without password from the refreshed target.`)),
  },
  {
    id: "RG-003", title: "Stored logon user in RFC destination to production", severity: "high", transaction: "SM59",
    remediation: "Clear stored logon data in inherited destinations; issue target-specific technical users with least privilege if a connection is genuinely needed.",
    dataset: "rfc",
    run: (ctx, rows) => rows
      .filter((r) => r.stored_user && (lc(r.target_sid) === lc(ctx.profile.source.sid) || isSourceHost(ctx, r.target_host)))
      .map((r) => f(`Destination ${r.destination} carries stored logon user '${r.stored_user}' for source host '${r.target_host}' — one click from a production logon.`)),
  },
  {
    id: "RG-004", title: "Logical system name still carries source name (BDLS not run)", severity: "critical", transaction: "BDLS",
    remediation: "Run BDLS to convert source logical system names to the target names in every client, then re-check partner profiles, ALE distribution model and workflow.",
    dataset: "logicalSystems",
    run: (ctx, rows) => rows
      .filter((r) => ctx.sourceLogical.has(lc(r.logical_system)))
      .map((r) => f(`Logical system '${r.logical_system}' is still defined — this is a source (${ctx.profile.source.sid}) name; BDLS conversion appears not to have run.`)),
  },
  {
    id: "RG-005", title: "Client logical system does not match target expectation", severity: "high", transaction: "SCC4 / BD54",
    remediation: "Assign each client its target logical system in SCC4 (after BDLS); a mismatch breaks ALE/IDoc routing and can send documents to production partners.",
    dataset: "clients",
    run: (ctx, rows) => {
      const expected = (ctx.profile.target.logicalSystems ?? []).map(lc);
      return rows.flatMap((r) => {
        if (ctx.sourceLogical.has(lc(r.logical_system)))
          return [f(`Client ${r.client} logical system '${r.logical_system}' is a source name.`)];
        if (expected.length && r.logical_system && !expected.includes(lc(r.logical_system)))
          return [f(`Client ${r.client} logical system '${r.logical_system}' is not one of the expected target names (${(ctx.profile.target.logicalSystems ?? []).join(", ")}).`)];
        if (!r.logical_system)
          return [f(`Client ${r.client} has no logical system assigned.`)];
        return [];
      });
    },
  },
  {
    id: "RG-006", title: "Released periodic background jobs copied from production still scheduled", severity: "high", transaction: "SM37 / BTCTRNS1",
    remediation: "Suspend inherited jobs (BTCTRNS1 / SM37) before opening; release only target-approved jobs from the allowlist after variant/recipient review.",
    dataset: "jobs",
    run: (ctx, rows) => {
      if (ctx.profile.jobPolicy === "allow") return [];
      const allowed = new Set((ctx.profile.allowedJobs ?? []).map(lc));
      return rows
        .filter((r) => ["released", "scheduled", "ready", "active"].includes(lc(r.status)) && truthy(r.periodic) && !allowed.has(lc(r.job_name)))
        .map((r) => f(`Periodic job ${r.job_name} (${r.program || "?"}) is '${r.status}' — inherited production schedule will fire in the target.`));
    },
  },
  {
    id: "RG-007", title: "Job variant or spool recipient still references production/external party", severity: "high", transaction: "SM37 / SE38 variants",
    remediation: "Review variants and spool recipients of every released job; replace production variants/recipients with target-safe values or deschedule the job.",
    dataset: "jobs",
    run: (ctx, rows) => rows.flatMap((r) => {
      const out: Finding[] = [];
      const dom = domainOf(r.recipient ?? "");
      if (dom && isExternalDomain(ctx, dom))
        out.push(f(`Job ${r.job_name} spool recipient '${r.recipient}' is an external domain not on the allowlist.`));
      if (r.variant && lc(r.variant).includes(lc(ctx.profile.source.sid)))
        out.push(f(`Job ${r.job_name} variant '${r.variant}' references source SID ${ctx.profile.source.sid}.`));
      return out;
    }),
  },
  {
    id: "RG-008", title: "Mail node active with external routing allowed", severity: "critical", transaction: "SCOT",
    remediation: "Deactivate the SMTP node in SCOT or restrict its address area to allowlisted test domains before opening; inherited production routing will deliver real mail.",
    dataset: "mailConfig",
    run: (ctx, rows) => {
      if (ctx.profile.mailPolicy === "allow") return [];
      return rows.flatMap((r) => {
        if (!truthy(r.active)) return [];
        const external = truthy(r.external_allowed) || lc(r.default_domain) === "*" || (r.default_domain && isExternalDomain(ctx, lc(r.default_domain)));
        if (!external) return [];
        if (ctx.profile.mailPolicy === "allow-listed" && r.default_domain && ctx.allowedDomains.has(lc(r.default_domain)) && !truthy(r.external_allowed)) return [];
        return [f(`Mail node ${r.node} is ACTIVE with external routing (default domain '${r.default_domain || "*"}', external_allowed='${r.external_allowed || ""}') under mail policy '${ctx.profile.mailPolicy ?? "block-external"}'.`)];
      });
    },
  },
  {
    id: "RG-009", title: "Queued SOST mail addressed to external recipients", severity: "critical", transaction: "SOST",
    remediation: "Delete or hold queued send requests in SOST before activating any mail node; copied production queues will be delivered on first send run.",
    dataset: "sostQueue",
    run: (ctx, rows) => {
      const max = ctx.profile.thresholds?.maxQueuedExternalMail ?? 0;
      const hits = rows.filter((r) => ["waiting", "queued", "ready", "error"].includes(lc(r.status)) && isExternalDomain(ctx, domainOf(r.recipient ?? "")));
      const total = hits.reduce((n, r) => n + (Number.parseInt(r.count || "1", 10) || 1), 0);
      if (total <= max) return [];
      return hits.map((r) => f(`SOST queue: ${r.count || 1} send request(s) '${r.status}' to external recipient '${r.recipient}' (total external queued ${total}, threshold ${max}).`));
    },
  },
  {
    id: "RG-010", title: "Partner profile port/RFC still routes to production partner", severity: "critical", transaction: "WE20 / WE21",
    remediation: "Repoint partner profile ports (WE21) and RFC destinations (WE20) to target/test partners; inherited profiles send IDocs to real production partners.",
    dataset: "partners",
    run: (ctx, rows) => {
      const rfcByName = new Map((ctx.data.get("rfc")?.rows ?? []).map((r) => [lc(r.destination), r]));
      return rows.flatMap((r) => {
        const dest = rfcByName.get(lc(r.rfc_destination));
        const viaRfc = dest && (lc(dest.target_sid) === lc(ctx.profile.source.sid) || isSourceHost(ctx, dest.target_host));
        const viaPartner = ctx.sourceLogical.has(lc(r.partner)) || lc(r.partner).includes(lc(ctx.profile.source.sid));
        if (viaRfc) return [f(`Partner ${r.partner} (${r.message_type || "?"}) port ${r.port || "?"} uses RFC destination ${r.rfc_destination} which targets source host '${dest!.target_host}'.`)];
        if (viaPartner) return [f(`Partner profile ${r.partner} (${r.message_type || "?"}) still names the source system/partner.`)];
        return [];
      });
    },
  },
  {
    id: "RG-011", title: "Transport route or domain controller still involves production", severity: "high", transaction: "STMS",
    remediation: "Restore the target's TMS configuration from the pre-refresh baseline (STMS): domain controller and routes must match the target landscape, not production's.",
    dataset: "transport",
    run: (ctx, rows) => {
      if (ctx.profile.environmentClass === "production") return [];
      const src = lc(ctx.profile.source.sid);
      return rows.flatMap((r) => {
        const out: Finding[] = [];
        if (lc(r.domain_controller) === src)
          out.push(f(`Transport domain controller is ${r.domain_controller} — the source/production system controls this target's TMS domain.`));
        if (lc(r.source_system) === src || lc(r.target_system) === src)
          out.push(f(`Transport route ${r.source_system} -> ${r.target_system} (layer ${r.layer || "?"}) imports from/to production ${ctx.profile.source.sid}.`));
        return out;
      });
    },
  },
  {
    id: "RG-012", title: "Printer/output device points at production spool or host", severity: "medium", transaction: "SPAD",
    remediation: "Restore target output devices in SPAD from the baseline; inherited devices print production documents (invoices, labels) on real printers.",
    dataset: "printers",
    run: (ctx, rows) => rows
      .filter((r) => isSourceHost(ctx, r.host) || isSourceHost(ctx, r.spool_server))
      .map((r) => f(`Device ${r.device} prints via host '${r.host}' spool server '${r.spool_server}' — a source/production host.`)),
  },
  {
    id: "RG-013", title: "Dialog users unlocked with production passwords not reset", severity: "high", transaction: "SU01 / SU10",
    remediation: "Lock inherited dialog users or force a password reset (SU10 mass change) before opening; production passwords must not work in the target. Counts only — never export password values.",
    dataset: "users",
    run: (ctx, rows) => {
      const max = ctx.profile.thresholds?.maxUnlockedDialogUsersNotReset ?? 0;
      const hits = rows.filter((r) => lc(r.user_type) === "dialog" && !truthy(r.locked) && !truthy(r.password_reset));
      if (hits.length <= max) return [];
      const sample = hits.slice(0, 5).map((r) => r.user).join(", ");
      return [f(`${hits.length} unlocked dialog user(s) still have un-reset production passwords (threshold ${max}); sample: ${sample}${hits.length > 5 ? ", …" : ""}.`)];
    },
  },
  {
    id: "RG-014", title: "Client role / change option still production-like", severity: "high", transaction: "SCC4",
    remediation: "Set the client role to the target class (e.g. Test/Customizing) and change options appropriately in SCC4; a 'Production' role suppresses warnings and misleads every downstream check.",
    dataset: "clients",
    run: (ctx, rows) => {
      if (ctx.profile.environmentClass === "production") return [];
      return rows
        .filter((r) => ["p", "production"].includes(lc(r.client_role)))
        .map((r) => f(`Client ${r.client} role is '${r.client_role}' (Production) in a ${ctx.profile.environmentClass} target; change_option='${r.change_option || ""}'.`));
    },
  },
  {
    id: "RG-015", title: "SE06 system change option set to modifiable in non-development target", severity: "medium", transaction: "SE06",
    remediation: "Set SE06 namespaces/components to 'Not modifiable' in quality/production-like targets; modifiable settings inherited from a copy invite direct changes without transport.",
    dataset: "changeOptions",
    run: (ctx, rows) => {
      if (ctx.profile.environmentClass === "development" || ctx.profile.environmentClass === "sandbox") return [];
      return rows
        .filter((r) => truthy(r.modifiable))
        .map((r) => f(`SE06 setting '${r.setting}' is modifiable in a ${ctx.profile.environmentClass} target.`));
    },
  },
  {
    id: "RG-016", title: "Secondary database connection (DBCO) points at source host", severity: "critical", transaction: "DBACOCKPIT / DBCO",
    remediation: "Delete or repoint inherited DBCO connections; a secondary connection to the production database lets target code read/write production data directly.",
    dataset: "dbConnections",
    run: (ctx, rows) => rows
      .filter((r) => isSourceHost(ctx, r.db_host))
      .map((r) => f(`DB connection ${r.connection} targets database '${r.db_name || "?"}' on source host '${r.db_host}'.`)),
  },
  {
    id: "RG-017", title: "Logon group / operation mode references source hosts", severity: "medium", transaction: "SMLG / RZ12",
    remediation: "Rebuild logon groups and operation-mode assignments (SMLG/RZ12) from target instances only; inherited entries reference hosts that do not belong to this system.",
    dataset: "logonGroups",
    run: (ctx, rows) => rows
      .filter((r) => isSourceHost(ctx, r.host))
      .map((r) => f(`Logon group ${r.group} instance '${r.instance}' is on source host '${r.host}'.`)),
  },
];

function makeCtx(profile: RefreshProfile, data: Map<string, LoadedDataset>, asOf: string): Ctx {
  return {
    profile, data, asOf,
    sourceHosts: new Set(profile.source.hosts.map(hostOf)),
    targetHosts: new Set(profile.target.hosts.map(hostOf)),
    allowedHosts: new Set((profile.allowedExternalHosts ?? []).map(hostOf)),
    sourceLogical: new Set(profile.source.logicalSystems.map(lc)),
    allowedDomains: new Set((profile.allowedMailDomains ?? []).map(lc)),
  };
}

export function analyze(profile: RefreshProfile, data: Map<string, LoadedDataset>, opts: { asOf: string; anonymised?: boolean; baseline?: Map<string, LoadedDataset> }): AnalysisResult {
  const ctx = makeCtx(profile, data, opts.asOf);
  const expiredAcceptances: string[] = [];
  const checks: CheckResult[] = CHECKS.map((def) => {
    const ds = data.get(def.dataset);
    if (!ds || !ds.present) {
      return {
        id: def.id, title: def.title, severity: def.severity, status: "unknown", transaction: def.transaction,
        remediation: def.remediation, dataset: def.dataset, findings: [],
        unknownReason: `Missing export ${ds?.spec.fileBase ?? def.dataset}.csv/.json (${ds?.spec.source ?? ""}). UNKNOWN is never treated as OK.`,
      };
    }
    let findings = def.run(ctx, ds.rows);
    // Accepted risks with expiry.
    for (const risk of profile.acceptedRisks ?? []) {
      if (risk.checkId !== def.id) continue;
      const matches = (x: Finding) => !risk.match || x.evidence.toLowerCase().includes(risk.match.toLowerCase());
      if (risk.expires >= opts.asOf) {
        findings = findings.map((x) => matches(x) ? { ...x, accepted: true, acceptanceNote: `Accepted risk: ${risk.reason} (expires ${risk.expires})` } : x);
      } else if (findings.some(matches)) {
        expiredAcceptances.push(`${def.id}: acceptance "${risk.reason}" expired ${risk.expires} (as of ${opts.asOf}) — finding counts again.`);
      }
    }
    const unaccepted = findings.filter((x) => !x.accepted);
    const status = findings.length === 0 ? "pass" : unaccepted.length === 0 ? "accepted" : "fail";
    return { id: def.id, title: def.title, severity: def.severity, status, transaction: def.transaction, remediation: def.remediation, dataset: def.dataset, findings };
  });

  const summary = { pass: 0, fail: 0, unknown: 0, accepted: 0, criticalFailures: 0, highFailures: 0 };
  for (const c of checks) {
    summary[c.status]++;
    if (c.status === "fail" && c.severity === "critical") summary.criticalFailures++;
    if (c.status === "fail" && c.severity === "high") summary.highFailures++;
  }

  let verdict: Verdict; let verdictReason: string;
  if (summary.criticalFailures > 0) {
    verdict = "DO-NOT-OPEN";
    verdictReason = `${summary.criticalFailures} critical check(s) failed — opening this target can reach production or external parties. Fix and re-export before opening.`;
  } else if (summary.unknown > 0) {
    verdict = "INCOMPLETE";
    verdictReason = `${summary.unknown} check(s) could not run because exports are missing. Absence of evidence is not evidence of safety — collect the missing exports and re-run.`;
  } else if (summary.fail > 0) {
    verdict = "OPEN-WITH-CAUTION";
    verdictReason = `No critical failures and evidence is complete, but ${summary.fail} check(s) failed. Work the checklist, or formally accept each risk with an expiry.`;
  } else {
    verdict = "SAFE-TO-OPEN";
    verdictReason = "All checks passed on complete evidence. Open under normal change control; this tool does not replace your post-copy runbook sign-off.";
  }

  const sevRank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, unknown: 1 };
  const checklist = checks
    .filter((c) => c.status === "fail" || c.status === "unknown")
    .sort((a, b) => (sevRank[a.status === "unknown" ? "unknown" : a.severity] - sevRank[b.status === "unknown" ? "unknown" : b.severity]) || a.id.localeCompare(b.id))
    .map((c, i) => ({
      order: i + 1,
      severity: (c.status === "unknown" ? "unknown" : c.severity) as Severity | "unknown",
      action: c.status === "unknown" ? `Collect missing export and re-run: ${c.unknownReason}` : `${c.title} — ${c.remediation}`,
      transaction: c.transaction, checkId: c.id,
    }));

  return {
    tool: "sap-refresh-guard", version: VERSION, asOf: opts.asOf, verdict, verdictReason,
    profile, anonymised: opts.anonymised ?? false,
    inputs: DATASETS.map((spec) => {
      const ds = data.get(spec.key);
      return { dataset: spec.key, fileName: ds?.fileName ?? null, present: ds?.present ?? false, rows: ds?.rows.length ?? 0, sha256: ds?.sha256 ?? null };
    }),
    checks, summary, checklist,
    diff: opts.baseline ? diffExports(profile, opts.baseline, data) : undefined,
    expiredAcceptances,
  };
}

/** Compare the pre-refresh target baseline with post-refresh exports. */
export function diffExports(profile: RefreshProfile, baseline: Map<string, LoadedDataset>, post: Map<string, LoadedDataset>): DiffEntry[] {
  const ctx = makeCtx(profile, post, "");
  const entries: DiffEntry[] = [];
  const configDatasets = new Set(["rfc", "clients", "mailConfig", "partners", "transport", "printers", "changeOptions", "dbConnections", "logonGroups"]);
  for (const spec of DATASETS) {
    const base = baseline.get(spec.key);
    const now = post.get(spec.key);
    if (!base?.present || !now?.present) continue;
    const keyOf = (r: Row) => spec.keyColumns.map((c) => r[c] ?? "").join(" | ");
    const baseMap = new Map(base.rows.map((r) => [keyOf(r), r]));
    const nowMap = new Map(now.rows.map((r) => [keyOf(r), r]));
    const referencesSource = (r: Row) => Object.values(r).some((v) =>
      isSourceHost(ctx, v) || lc(v) === lc(profile.source.sid) || ctx.sourceLogical.has(lc(v)));
    for (const [key, row] of nowMap) {
      const before = baseMap.get(key);
      if (!before) {
        entries.push({ dataset: spec.key, kind: "added", key, detail: `New after refresh: ${JSON.stringify(row)}`, restorationCandidate: false, contamination: referencesSource(row) });
      } else {
        const changed = spec.columns.filter((c) => (before[c] ?? "") !== (row[c] ?? ""));
        if (changed.length) {
          entries.push({
            dataset: spec.key, kind: "changed", key,
            detail: changed.map((c) => `${c}: '${before[c] ?? ""}' -> '${row[c] ?? ""}'`).join("; "),
            restorationCandidate: configDatasets.has(spec.key), contamination: referencesSource(row),
          });
        }
      }
    }
    for (const [key, row] of baseMap) {
      if (!nowMap.has(key)) {
        entries.push({ dataset: spec.key, kind: "removed", key, detail: `In baseline, gone after refresh: ${JSON.stringify(row)}`, restorationCandidate: configDatasets.has(spec.key), contamination: false });
      }
    }
  }
  return entries.sort((a, b) => a.dataset.localeCompare(b.dataset) || a.key.localeCompare(b.key) || a.kind.localeCompare(b.kind));
}

export const VERDICT_RANK: Record<Verdict, number> = { "SAFE-TO-OPEN": 0, "OPEN-WITH-CAUTION": 1, "INCOMPLETE": 2, "DO-NOT-OPEN": 3 };
