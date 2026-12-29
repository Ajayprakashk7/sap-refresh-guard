import { Anonymiser } from "./anonymise.js";
import type { AnalysisResult } from "./types.js";

export interface SensitiveValue { kind: string; value: string }

/** Return a copy of the result with SIDs/hosts/users/domains replaced by stable tokens. */
export function anonymiseResult(result: AnalysisResult, extra: SensitiveValue[] = []): AnalysisResult {
  const anon = new Anonymiser();
  const p = result.profile;
  const sensitive: SensitiveValue[] = [
    { kind: "SID", value: p.source.sid }, { kind: "SID", value: p.target.sid },
    ...p.source.hosts.map((h) => ({ kind: "HOST", value: h })),
    ...p.target.hosts.map((h) => ({ kind: "HOST", value: h })),
    ...(p.allowedExternalHosts ?? []).map((h) => ({ kind: "HOST", value: h })),
    ...p.source.logicalSystems.map((h) => ({ kind: "LOGSYS", value: h })),
    ...(p.target.logicalSystems ?? []).map((h) => ({ kind: "LOGSYS", value: h })),
    ...(p.allowedMailDomains ?? []).map((h) => ({ kind: "DOMAIN", value: h })),
    ...extra,
  ];
  const clone: AnalysisResult = JSON.parse(JSON.stringify(result));
  clone.anonymised = true;
  const scrub = (s: string) => anon.scrub(s, sensitive);
  clone.verdictReason = scrub(clone.verdictReason);
  clone.profile = JSON.parse(scrub(JSON.stringify(clone.profile)));
  for (const c of clone.checks) {
    c.findings = c.findings.map((x) => ({ ...x, evidence: scrub(x.evidence), acceptanceNote: x.acceptanceNote ? scrub(x.acceptanceNote) : undefined }));
    if (c.unknownReason) c.unknownReason = scrub(c.unknownReason);
  }
  clone.checklist = clone.checklist.map((c) => ({ ...c, action: scrub(c.action) }));
  clone.expiredAcceptances = clone.expiredAcceptances.map(scrub);
  if (clone.diff) clone.diff = clone.diff.map((d) => ({ ...d, key: scrub(d.key), detail: scrub(d.detail) }));
  return clone;
}

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const statusIcon = (s: string) => ({ pass: "PASS", fail: "FAIL", unknown: "UNKNOWN", accepted: "ACCEPTED" } as Record<string, string>)[s] ?? s;

export function renderMarkdown(r: AnalysisResult): string {
  const lines: string[] = [];
  lines.push(`# SAP Refresh Guard — post-refresh safety report`);
  lines.push("");
  lines.push(`**Verdict: ${r.verdict}**`);
  lines.push("");
  lines.push(r.verdictReason);
  lines.push("");
  lines.push(`- Source: ${r.profile.source.sid} (${r.profile.source.hosts.join(", ") || "hosts n/a"}) → Target: ${r.profile.target.sid} (${r.profile.target.hosts.join(", ") || "hosts n/a"}), environment class: ${r.profile.environmentClass}`);
  lines.push(`- As of: ${r.asOf} · Tool: ${r.tool} ${r.version} · Anonymised: ${r.anonymised ? "yes" : "no"}`);
  lines.push(`- Checks: ${r.summary.pass} pass, ${r.summary.fail} fail (${r.summary.criticalFailures} critical, ${r.summary.highFailures} high), ${r.summary.unknown} unknown, ${r.summary.accepted} accepted-risk`);
  lines.push("");
  lines.push(`## Checks`);
  lines.push("");
  lines.push(`| ID | Severity | Status | Check | Transaction |`);
  lines.push(`|---|---|---|---|---|`);
  for (const c of r.checks) lines.push(`| ${c.id} | ${c.severity} | ${statusIcon(c.status)} | ${c.title} | ${c.transaction} |`);
  lines.push("");
  lines.push(`## Findings (evidence)`);
  for (const c of r.checks) {
    if (c.status === "pass") continue;
    lines.push("");
    lines.push(`### ${c.id} ${c.title} — ${statusIcon(c.status)} (${c.severity}, ${c.transaction})`);
    if (c.unknownReason) lines.push(`- UNKNOWN: ${c.unknownReason}`);
    for (const x of c.findings) lines.push(`- ${x.evidence}${x.accepted ? ` [${x.acceptanceNote}]` : ""}`);
    lines.push(`- Remediation: ${c.remediation}`);
  }
  if (r.expiredAcceptances.length) {
    lines.push(""); lines.push(`## Expired accepted risks`);
    for (const e of r.expiredAcceptances) lines.push(`- ${e}`);
  }
  lines.push(""); lines.push(`## Pre-open checklist (in order)`);
  if (!r.checklist.length) lines.push(`- Nothing outstanding. Open under normal change control.`);
  for (const c of r.checklist) lines.push(`${c.order}. [${c.severity}] (${c.checkId}, ${c.transaction}) ${c.action}`);
  if (r.diff) {
    lines.push(""); lines.push(`## Baseline diff (pre-refresh target vs post-refresh)`);
    lines.push("");
    lines.push(`${r.diff.length} difference(s): ${r.diff.filter((d) => d.contamination).length} referencing source/production (contamination), ${r.diff.filter((d) => d.restorationCandidate).length} baseline configuration item(s) to consider restoring.`);
    for (const d of r.diff) lines.push(`- [${d.dataset}] ${d.kind} ${d.key}${d.contamination ? " ⚠ references source" : ""}${d.restorationCandidate ? " ↩ restoration candidate" : ""}: ${d.detail}`);
  }
  lines.push(""); lines.push(`## Input evidence (SHA-256)`);
  lines.push("");
  lines.push(`| Dataset | File | Rows | SHA-256 |`);
  lines.push(`|---|---|---|---|`);
  for (const i of r.inputs) lines.push(`| ${i.dataset} | ${i.fileName ?? "MISSING"} | ${i.rows} | ${i.sha256 ?? "—"} |`);
  lines.push("");
  lines.push(`---`);
  lines.push(`Offline analysis of exports only. This tool never connects to SAP and cannot prove a target is safe beyond the exports supplied; missing exports are reported UNKNOWN, never OK. Confirm remediation in the named transactions under your change process.`);
  return lines.join("\n") + "\n";
}

export function renderHtml(r: AnalysisResult): string {
  const colour = { "SAFE-TO-OPEN": "#137333", "OPEN-WITH-CAUTION": "#b06000", "DO-NOT-OPEN": "#b3261e", "INCOMPLETE": "#5f6368" }[r.verdict];
  const rows = r.checks.map((c) => `<tr><td>${c.id}</td><td>${esc(c.severity)}</td><td>${statusIcon(c.status)}</td><td>${esc(c.title)}</td><td>${esc(c.transaction)}</td></tr>`).join("\n");
  const findings = r.checks.filter((c) => c.status !== "pass").map((c) =>
    `<h3>${c.id} ${esc(c.title)} — ${statusIcon(c.status)} (${esc(c.severity)}, ${esc(c.transaction)})</h3><ul>` +
    (c.unknownReason ? `<li>UNKNOWN: ${esc(c.unknownReason)}</li>` : "") +
    c.findings.map((x) => `<li>${esc(x.evidence)}${x.accepted ? ` [${esc(x.acceptanceNote ?? "")}]` : ""}</li>`).join("") +
    `<li><em>Remediation:</em> ${esc(c.remediation)}</li></ul>`).join("\n");
  const checklist = r.checklist.length
    ? `<ol>${r.checklist.map((c) => `<li>[${esc(c.severity)}] (${c.checkId}, ${esc(c.transaction)}) ${esc(c.action)}</li>`).join("")}</ol>`
    : `<p>Nothing outstanding. Open under normal change control.</p>`;
  const inputs = r.inputs.map((i) => `<tr><td>${esc(i.dataset)}</td><td>${esc(i.fileName ?? "MISSING")}</td><td>${i.rows}</td><td><code>${esc(i.sha256 ?? "—")}</code></td></tr>`).join("\n");
  const diff = r.diff ? `<h2>Baseline diff</h2><ul>${r.diff.map((d) => `<li>[${esc(d.dataset)}] ${esc(d.kind)} ${esc(d.key)}${d.contamination ? " ⚠ references source" : ""}${d.restorationCandidate ? " ↩ restoration candidate" : ""}: ${esc(d.detail)}</li>`).join("")}</ul>` : "";
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>SAP Refresh Guard — ${r.verdict}</title>
<style>body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:60rem;padding:0 1rem;line-height:1.45}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:.35rem .5rem;text-align:left}.verdict{color:#fff;background:${colour};padding:1rem;border-radius:.5rem}code{font-size:.8em;word-break:break-all}</style></head>
<body><h1>SAP Refresh Guard — post-refresh safety report</h1>
<div class="verdict"><strong>Verdict: ${r.verdict}</strong><br>${esc(r.verdictReason)}</div>
<p>Source ${esc(r.profile.source.sid)} → Target ${esc(r.profile.target.sid)} (${esc(r.profile.environmentClass)}) · As of ${esc(r.asOf)} · ${r.tool} ${r.version} · Anonymised: ${r.anonymised ? "yes" : "no"}<br>
Checks: ${r.summary.pass} pass, ${r.summary.fail} fail (${r.summary.criticalFailures} critical, ${r.summary.highFailures} high), ${r.summary.unknown} unknown, ${r.summary.accepted} accepted-risk</p>
<h2>Checks</h2><table><tr><th>ID</th><th>Severity</th><th>Status</th><th>Check</th><th>Transaction</th></tr>${rows}</table>
<h2>Findings (evidence)</h2>${findings || "<p>None.</p>"}
<h2>Pre-open checklist (in order)</h2>${checklist}
${diff}
<h2>Input evidence (SHA-256)</h2><table><tr><th>Dataset</th><th>File</th><th>Rows</th><th>SHA-256</th></tr>${inputs}</table>
<hr><p>Offline analysis of exports only. This tool never connects to SAP and cannot prove a target is safe beyond the exports supplied; missing exports are UNKNOWN, never OK.</p>
</body></html>\n`;
}

export function renderJson(r: AnalysisResult): string {
  return JSON.stringify(r, null, 2) + "\n";
}
