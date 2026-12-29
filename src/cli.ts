#!/usr/bin/env node
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { analyze, VERDICT_RANK } from "./engine.js";
import { DATASETS, loadExports, loadProfile } from "./loader.js";
import { anonymiseResult, renderHtml, renderJson, renderMarkdown, type SensitiveValue } from "./report.js";
import { VERSION } from "./version.js";
import type { LoadedDataset, Verdict } from "./types.js";

const HELP = `sap-refresh-guard ${VERSION} — offline post-refresh safety checker for SAP system copies

Usage:
  sap-refresh-guard analyze <export-folder> [options]
  sap-refresh-guard schemas
  sap-refresh-guard --help | --version

Options:
  --profile <file>    Refresh profile JSON (default: <export-folder>/profile.json)
  --baseline <folder> Pre-refresh target exports, for baseline diff / restoration list
  --out <folder>      Write report files here (default: print Markdown to stdout only)
  --name <name>       Report base name (default: refresh-report)
  --format <list>     md,html,json (default: md,html,json)
  --as-of <date>      Deterministic date YYYY-MM-DD for accepted-risk expiry (default: today)
  --anonymise         Replace SIDs/hosts/users/domains with stable hash tokens
  --fail-on <level>   never | caution | incomplete | do-not-open (default: do-not-open)
                      Exit 1 when the verdict is at or worse than the level. Exit 2 = usage/input error.

This tool is read-only and offline. It never connects to SAP. Missing exports
are reported UNKNOWN and make the verdict INCOMPLETE — never silently OK.`;

function collectSensitive(data: Map<string, LoadedDataset>): SensitiveValue[] {
  const out: SensitiveValue[] = [];
  const add = (kind: string, v: string | undefined) => { if (v && v.trim().length >= 2) out.push({ kind, value: v.trim() }); };
  for (const ds of data.values()) {
    for (const r of ds.rows) {
      add("USER", r.user); add("USER", r.stored_user); add("USER", r.created_by);
      add("HOST", r.target_host); add("HOST", r.host); add("HOST", r.db_host); add("HOST", r.spool_server);
      add("SID", r.target_sid); add("SID", r.source_system); add("SID", r.domain_controller);
      add("LOGSYS", r.logical_system); add("LOGSYS", r.partner);
    }
  }
  return out;
}

function main(argv: string[]): number {
  const [cmd, ...rest] = argv;
  if (!cmd || cmd === "--help" || cmd === "-h") { console.log(HELP); return 0; }
  if (cmd === "--version" || cmd === "-v") { console.log(VERSION); return 0; }
  if (cmd === "schemas") {
    console.log("Export one CSV (comma/semicolon/tab, SAP ALV style) or JSON file per dataset into a folder,\nplus profile.json. Column names are case-insensitive; extra columns are ignored.\n");
    for (const d of DATASETS) console.log(`${d.fileBase}.csv\n  source:  ${d.source}\n  columns: ${d.columns.join(", ")}\n`);
    console.log(`profile.json\n  { "source": {"sid","hosts":[],"logicalSystems":[]}, "target": {"sid","hosts":[],"logicalSystems":[]},\n    "environmentClass": "quality|development|sandbox|training|production",\n    "allowedExternalHosts": [], "allowedMailDomains": [], "mailPolicy": "block-external|allow-listed|allow",\n    "jobPolicy": "no-released|allow", "allowedJobs": [],\n    "thresholds": {"maxUnlockedDialogUsersNotReset": 0, "maxQueuedExternalMail": 0},\n    "acceptedRisks": [{"checkId","match?","reason","expires"}] }`);
    return 0;
  }
  if (cmd !== "analyze") { console.error(`Unknown command: ${cmd}\n\n${HELP}`); return 2; }
  const folder = rest.find((a) => !a.startsWith("--"));
  if (!folder) { console.error("analyze needs an export folder.\n\n" + HELP); return 2; }
  const opt = (name: string) => { const i = rest.indexOf(name); return i >= 0 ? rest[i + 1] : undefined; };
  const failOn = opt("--fail-on") ?? "do-not-open";
  const failRank: Record<string, number> = { never: 99, caution: 1, incomplete: 2, "do-not-open": 3 };
  if (!(failOn in failRank)) { console.error(`Invalid --fail-on: ${failOn}`); return 2; }
  const asOf = opt("--as-of") ?? new Date().toISOString().slice(0, 10);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(asOf)) { console.error(`Invalid --as-of date: ${asOf}`); return 2; }
  try {
    const profile = loadProfile(opt("--profile") ?? join(folder, "profile.json"));
    const data = loadExports(folder);
    const baselineFolder = opt("--baseline");
    const baseline = baselineFolder ? loadExports(baselineFolder) : undefined;
    let result = analyze(profile, data, { asOf, baseline });
    if (rest.includes("--anonymise")) {
      const extra = collectSensitive(data);
      if (baseline) extra.push(...collectSensitive(baseline));
      result = anonymiseResult(result, extra);
    }
    const out = opt("--out");
    if (out) {
      mkdirSync(out, { recursive: true });
      const name = opt("--name") ?? "refresh-report";
      const formats = (opt("--format") ?? "md,html,json").split(",").map((s) => s.trim());
      if (formats.includes("md")) writeFileSync(join(out, `${name}.md`), renderMarkdown(result));
      if (formats.includes("html")) writeFileSync(join(out, `${name}.html`), renderHtml(result));
      if (formats.includes("json")) writeFileSync(join(out, `${name}.json`), renderJson(result));
      console.log(`Verdict: ${result.verdict} — ${result.verdictReason}`);
      console.log(`Checks: ${result.summary.pass} pass, ${result.summary.fail} fail (${result.summary.criticalFailures} critical), ${result.summary.unknown} unknown, ${result.summary.accepted} accepted-risk. Reports written to ${out}/${name}.{${formats.join(",")}}`);
    } else {
      console.log(renderMarkdown(result));
    }
    return VERDICT_RANK[result.verdict as Verdict] >= failRank[failOn] ? 1 : 0;
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }
}

process.exitCode = main(process.argv.slice(2));
