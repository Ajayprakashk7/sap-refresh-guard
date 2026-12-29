import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { analyze, loadExports, loadProfile, parseCsv, anonymiseResult, renderMarkdown, renderHtml, renderJson, DATASETS, CHECKS } from "../dist/index.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const profile = () => JSON.parse(readFileSync(join(root, "examples/do-not-open/profile.json"), "utf8"));

function dataWith(overrides = {}) {
  const map = new Map();
  for (const spec of DATASETS) {
    map.set(spec.key, { spec, present: true, fileName: `${spec.fileBase}.csv`, sha256: "x".repeat(64), rows: overrides[spec.key] ?? [] });
  }
  return map;
}
const run = (overrides, prof = profile()) => analyze(prof, dataWith(overrides), { asOf: "2026-12-30" });
const check = (r, id) => r.checks.find((c) => c.id === id);

test("csv: BOM, CRLF, semicolon ALV export with quoted delimiter", () => {
  const rows = parseCsv("\uFEFFdestination;description\r\nPRDCLNT100;\"Prod; main\"\r\nDEVCLNT100;Dev\r\n");
  assert.equal(rows.length, 2);
  assert.equal(rows[0].destination, "PRDCLNT100");
  assert.equal(rows[0].description, "Prod; main");
});

test("csv: tab detection, quoted commas and embedded newline", () => {
  const rows = parseCsv('job_name\trecipient\nA\t"x,y@example.com"\nB\t"line1\nline2"\n');
  assert.equal(rows[0].recipient, "x,y@example.com");
  assert.equal(rows[1].recipient, "line1\nline2");
});

test("at least 14 checks, each with severity, transaction and remediation", () => {
  assert.ok(CHECKS.length >= 14, `only ${CHECKS.length} checks`);
  for (const c of CHECKS) { assert.ok(c.severity && c.transaction && c.remediation, c.id); }
});

test("dirty fixture: DO-NOT-OPEN, every check fails, 7 critical", () => {
  const dir = join(root, "examples/do-not-open");
  const r = analyze(loadProfile(join(dir, "profile.json")), loadExports(dir), { asOf: "2026-12-30" });
  assert.equal(r.verdict, "DO-NOT-OPEN");
  assert.equal(r.summary.fail, 17);
  assert.equal(r.summary.criticalFailures, 7);
  assert.match(check(r, "RG-001").findings[0].evidence, /PRDCLNT100/);
  assert.match(check(r, "RG-004").findings[0].evidence, /BDLS/);
});

test("clean fixture: SAFE-TO-OPEN with all checks passing", () => {
  const dir = join(root, "examples/clean");
  const r = analyze(loadProfile(join(dir, "profile.json")), loadExports(dir), { asOf: "2026-12-30" });
  assert.equal(r.verdict, "SAFE-TO-OPEN");
  assert.equal(r.summary.pass, 17);
  assert.equal(r.checklist.length, 0);
});

test("missing export is UNKNOWN and verdict INCOMPLETE, never OK", () => {
  const data = dataWith();
  const spec = DATASETS.find((d) => d.key === "mailConfig");
  data.set("mailConfig", { spec, present: false, rows: [] });
  const r = analyze(profile(), data, { asOf: "2026-12-30" });
  assert.equal(check(r, "RG-008").status, "unknown");
  assert.equal(r.verdict, "INCOMPLETE");
  assert.ok(r.checklist.some((c) => c.checkId === "RG-008"));
});

test("critical failure outranks INCOMPLETE", () => {
  const data = dataWith({ rfc: [{ destination: "X", target_host: "prd-app01.example.com", target_sid: "PRD", trusted: "N", stored_user: "" }] });
  const spec = DATASETS.find((d) => d.key === "jobs");
  data.set("jobs", { spec, present: false, rows: [] });
  const r = analyze(profile(), data, { asOf: "2026-12-30" });
  assert.equal(r.verdict, "DO-NOT-OPEN");
  assert.ok(r.summary.unknown > 0);
});

test("non-critical failure only: OPEN-WITH-CAUTION", () => {
  const r = run({ printers: [{ device: "P1", host: "prd-app01.example.com", spool_server: "", access_method: "U" }] });
  assert.equal(r.verdict, "OPEN-WITH-CAUTION");
  assert.equal(check(r, "RG-012").status, "fail");
});

test("accepted risk with future expiry downgrades check to accepted", () => {
  const prof = profile();
  prof.acceptedRisks = [{ checkId: "RG-012", reason: "Printer decommissioned, ticket 123", expires: "2027-06-30" }];
  const r = run({ printers: [{ device: "P1", host: "prd-app01.example.com", spool_server: "", access_method: "U" }] }, prof);
  assert.equal(check(r, "RG-012").status, "accepted");
  assert.equal(r.verdict, "SAFE-TO-OPEN");
});

test("expired accepted risk counts again and is reported", () => {
  const prof = profile();
  prof.acceptedRisks = [{ checkId: "RG-012", reason: "old acceptance", expires: "2026-01-31" }];
  const r = run({ printers: [{ device: "P1", host: "prd-app01.example.com", spool_server: "", access_method: "U" }] }, prof);
  assert.equal(check(r, "RG-012").status, "fail");
  assert.equal(r.expiredAcceptances.length, 1);
});

test("accepted risk match substring only covers matching findings", () => {
  const prof = profile();
  prof.acceptedRisks = [{ checkId: "RG-001", match: "BANK_INTERFACE", reason: "approved bank link", expires: "2027-01-01" }];
  const r = run({ rfc: [
    { destination: "BANK_INTERFACE", target_host: "prd-app01.example.com", target_sid: "PRD", trusted: "N", stored_user: "" },
    { destination: "OTHER", target_host: "prd-app01.example.com", target_sid: "PRD", trusted: "N", stored_user: "" },
  ] }, prof);
  assert.equal(check(r, "RG-001").status, "fail");
  assert.equal(check(r, "RG-001").findings.filter((x) => x.accepted).length, 1);
});

test("user threshold: unlocked dialog users within threshold pass", () => {
  const prof = profile();
  prof.thresholds.maxUnlockedDialogUsersNotReset = 5;
  const users = [{ user: "A", user_type: "dialog", locked: "N", password_reset: "N" }, { user: "B", user_type: "dialog", locked: "N", password_reset: "N" }];
  assert.equal(check(run({ users }, prof), "RG-013").status, "pass");
  assert.equal(check(run({ users }), "RG-013").status, "fail");
});

test("trusted RFC: allowed DEV host passes, unknown host fails", () => {
  const ok = run({ rfc: [{ destination: "DEVCLNT100", target_host: "dev-app01.example.com", target_sid: "DEV", trusted: "Y", stored_user: "" }] });
  assert.equal(check(ok, "RG-002").status, "pass");
  const bad = run({ rfc: [{ destination: "EXT", target_host: "unknown.example.net", target_sid: "EXT", trusted: "Y", stored_user: "" }] });
  assert.equal(check(bad, "RG-002").status, "fail");
});

test("partner profile joins through RFC destination to production", () => {
  const r = run({
    rfc: [{ destination: "BANK_INTERFACE", target_host: "prd-app01.example.com", target_sid: "PRD", trusted: "N", stored_user: "" }],
    partners: [{ partner: "BANK", partner_type: "LI", port: "P1", rfc_destination: "BANK_INTERFACE", message_type: "PAYEXT" }],
  });
  assert.equal(check(r, "RG-010").status, "fail");
  assert.match(check(r, "RG-010").findings[0].evidence, /PAYEXT/);
});

test("mail policy allow-listed: test domain passes, wildcard fails", () => {
  const prof = profile(); prof.mailPolicy = "allow-listed";
  const ok = run({ mailConfig: [{ node: "SMTP", active: "Y", default_domain: "test.example.com", external_allowed: "N" }] }, prof);
  assert.equal(check(ok, "RG-008").status, "pass");
  const bad = run({ mailConfig: [{ node: "SMTP", active: "Y", default_domain: "*", external_allowed: "Y" }] }, prof);
  assert.equal(check(bad, "RG-008").status, "fail");
});

test("SOST: internal queued mail passes, external counts against threshold", () => {
  const internal = run({ sostQueue: [{ recipient: "a@example.com", status: "waiting", count: "99" }] });
  assert.equal(check(internal, "RG-009").status, "pass");
  const external = run({ sostQueue: [{ recipient: "a@customer.example.org", status: "waiting", count: "3" }] });
  assert.equal(check(external, "RG-009").status, "fail");
});

test("jobs: allowlisted periodic job passes, inherited invoice run fails", () => {
  const r = run({ jobs: [
    { job_name: "QAS_HOUSEKEEPING", status: "released", periodic: "Y", program: "X", variant: "QAS", recipient: "", created_by: "" },
    { job_name: "INVOICE_RUN", status: "released", periodic: "Y", program: "Y", variant: "PRD_MONTHLY", recipient: "b@customer.example.org", created_by: "" },
  ] });
  assert.equal(check(r, "RG-006").findings.length, 1);
  assert.equal(check(r, "RG-007").findings.length, 2);
});

test("transport: production domain controller fails in quality target", () => {
  const r = run({ transport: [{ source_system: "DEV", target_system: "QAS", layer: "SAP", domain_controller: "PRD" }] });
  assert.equal(check(r, "RG-011").status, "fail");
});

test("baseline diff flags contamination and restoration candidates", () => {
  const post = loadExports(join(root, "examples/do-not-open"));
  const base = loadExports(join(root, "examples/baseline-qas"));
  const r = analyze(profile(), post, { asOf: "2026-12-30", baseline: base });
  assert.ok(r.diff.length > 0);
  assert.ok(r.diff.some((d) => d.contamination), "expected source-referencing diff entries");
  assert.ok(r.diff.some((d) => d.restorationCandidate), "expected restoration candidates");
  assert.ok(r.diff.some((d) => d.dataset === "clients" && d.kind === "changed"));
});

test("anonymiser: stable tokens, no real SID/host/user leaks", () => {
  const dir = join(root, "examples/do-not-open");
  const r = analyze(loadProfile(join(dir, "profile.json")), loadExports(dir), { asOf: "2026-12-30" });
  const extra = [{ kind: "USER", value: "JDOE" }, { kind: "USER", value: "RFC_PRD_USER" }];
  const a = renderMarkdown(anonymiseResult(r, extra));
  const b = renderMarkdown(anonymiseResult(r, extra));
  assert.equal(a, b, "anonymisation must be deterministic");
  for (const leak of ["prd-app01", "PRDCLNT100", "JDOE", "RFC_PRD_USER", "customer.example.org"]) {
    assert.ok(!a.includes(leak), `leaked ${leak}`);
  }
  assert.match(a, /SID-[0-9A-F]{6}/);
});

test("reports: markdown, HTML and JSON carry verdict and input hashes", () => {
  const dir = join(root, "examples/do-not-open");
  const r = analyze(loadProfile(join(dir, "profile.json")), loadExports(dir), { asOf: "2026-12-30" });
  assert.match(renderMarkdown(r), /DO-NOT-OPEN/);
  assert.match(renderHtml(r), /DO-NOT-OPEN/);
  const json = JSON.parse(renderJson(r));
  assert.equal(json.verdict, "DO-NOT-OPEN");
  assert.ok(json.inputs.every((i) => i.present && /^[0-9a-f]{64}$/.test(i.sha256)));
});

test("loader: JSON exports are accepted and hashed", () => {
  const dir = mkdtempSync(join(tmpdir(), "srg-"));
  writeFileSync(join(dir, "jobs.json"), JSON.stringify([{ job_name: "X", status: "released", periodic: "Y" }]));
  const data = loadExports(dir);
  assert.equal(data.get("jobs").present, true);
  assert.equal(data.get("jobs").rows[0].job_name, "X");
  assert.match(data.get("jobs").sha256, /^[0-9a-f]{64}$/);
  assert.equal(data.get("rfc").present, false);
});

test("deterministic: identical inputs and as-of give identical results", () => {
  const dir = join(root, "examples/do-not-open");
  const a = analyze(loadProfile(join(dir, "profile.json")), loadExports(dir), { asOf: "2026-12-30" });
  const b = analyze(loadProfile(join(dir, "profile.json")), loadExports(dir), { asOf: "2026-12-30" });
  assert.deepEqual(a, b);
});

test("checklist is ordered critical-first", () => {
  const dir = join(root, "examples/do-not-open");
  const r = analyze(loadProfile(join(dir, "profile.json")), loadExports(dir), { asOf: "2026-12-30" });
  assert.equal(r.checklist[0].severity, "critical");
  assert.equal(r.checklist.at(-1).severity, "medium");
});

test("CLI exit codes: dirty=1 by default, clean=0, --fail-on never=0, bad input=2", () => {
  const cli = join(root, "dist/cli.js");
  const dirty = spawnSync(process.execPath, [cli, "analyze", join(root, "examples/do-not-open"), "--as-of", "2026-12-30"], { encoding: "utf8" });
  assert.equal(dirty.status, 1);
  const clean = spawnSync(process.execPath, [cli, "analyze", join(root, "examples/clean"), "--as-of", "2026-12-30"], { encoding: "utf8" });
  assert.equal(clean.status, 0);
  const never = spawnSync(process.execPath, [cli, "analyze", join(root, "examples/do-not-open"), "--fail-on", "never"], { encoding: "utf8" });
  assert.equal(never.status, 0);
  const bad = spawnSync(process.execPath, [cli, "analyze", join(root, "examples/nope")], { encoding: "utf8" });
  assert.equal(bad.status, 2);
  const schemas = execFileSync(process.execPath, [cli, "schemas"], { encoding: "utf8" });
  assert.match(schemas, /rfc-destinations\.csv/);
});

test("CLI --out writes md/html/json report files", () => {
  const out = mkdtempSync(join(tmpdir(), "srg-out-"));
  const cli = join(root, "dist/cli.js");
  const res = spawnSync(process.execPath, [cli, "analyze", join(root, "examples/clean"), "--out", out, "--name", "r", "--as-of", "2026-12-30"], { encoding: "utf8" });
  assert.equal(res.status, 0);
  for (const ext of ["md", "html", "json"]) assert.ok(existsSync(join(out, `r.${ext}`)), ext);
  assert.match(readFileSync(join(out, "r.md"), "utf8"), /SAFE-TO-OPEN/);
});
