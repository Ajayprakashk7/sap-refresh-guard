import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { parseCsv } from "./csv.js";
import type { DatasetSpec, LoadedDataset, RefreshProfile, Row } from "./types.js";

export const DATASETS: DatasetSpec[] = [
  { key: "rfc", fileBase: "rfc-destinations", source: "SM59 / RFCDES (+ RFCDES trusted flag, stored logon user name only — never passwords)", columns: ["destination", "type", "target_host", "target_sid", "trusted", "stored_user", "description"], keyColumns: ["destination"], required: true },
  { key: "clients", fileBase: "clients", source: "SCC4 / T000 (client, logical system, client role, change options)", columns: ["client", "logical_system", "client_role", "change_option", "description"], keyColumns: ["client"], required: true },
  { key: "logicalSystems", fileBase: "logical-systems", source: "BD54 / TBDLS (defined logical system names)", columns: ["logical_system", "description"], keyColumns: ["logical_system"], required: true },
  { key: "jobs", fileBase: "jobs", source: "SM37 / TBTCP (job name, status, periodicity, program, variant, spool recipient)", columns: ["job_name", "status", "periodic", "program", "variant", "recipient", "created_by"], keyColumns: ["job_name"], required: true },
  { key: "mailConfig", fileBase: "mail-config", source: "SCOT (SMTP nodes, active flag, address area / default domain, external routing)", columns: ["node", "active", "default_domain", "external_allowed"], keyColumns: ["node"], required: true },
  { key: "sostQueue", fileBase: "sost-queue", source: "SOST summary (queued/waiting send requests by recipient — counts or one row per recipient)", columns: ["recipient", "status", "count"], keyColumns: ["recipient", "status"], required: true },
  { key: "partners", fileBase: "partner-profiles", source: "WE20 / EDPP1 (+ EDP21 port, outbound message types)", columns: ["partner", "partner_type", "port", "rfc_destination", "message_type"], keyColumns: ["partner", "message_type"], required: true },
  { key: "transport", fileBase: "transport-routes", source: "STMS / TMS summary (transport routes, domain controller)", columns: ["source_system", "target_system", "layer", "domain_controller"], keyColumns: ["source_system", "target_system", "layer"], required: true },
  { key: "printers", fileBase: "printers", source: "SPAD / TSP03 (output devices, host printer / spool server)", columns: ["device", "host", "spool_server", "access_method"], keyColumns: ["device"], required: true },
  { key: "users", fileBase: "users-summary", source: "SU01 / USR02 summary (user, type, lock flag, password-reset-after-refresh flag — NEVER password values or hashes)", columns: ["user", "user_type", "locked", "password_reset"], keyColumns: ["user"], required: true },
  { key: "changeOptions", fileBase: "change-options", source: "SE06 (system change option per namespace/component)", columns: ["setting", "modifiable"], keyColumns: ["setting"], required: true },
  { key: "dbConnections", fileBase: "db-connections", source: "DBACOCKPIT / DBCO (secondary database connections, host only — never credentials)", columns: ["connection", "db_host", "db_name"], keyColumns: ["connection"], required: true },
  { key: "logonGroups", fileBase: "logon-groups", source: "SMLG / RZ12 (logon groups and operation-mode instance assignments)", columns: ["group", "host", "instance"], keyColumns: ["group", "instance"], required: true },
];

export function sha256(data: string | Buffer): string {
  return createHash("sha256").update(data).digest("hex");
}

function normaliseRows(raw: unknown): Row[] {
  const arr = Array.isArray(raw) ? raw : (raw as { rows?: unknown[] })?.rows;
  if (!Array.isArray(arr)) throw new Error("JSON export must be an array of row objects or { \"rows\": [...] }");
  return arr.map((r) => {
    const out: Row = {};
    for (const [k, v] of Object.entries(r as Record<string, unknown>)) {
      out[k.trim().toLowerCase().replace(/[\s-]+/g, "_")] = v === null || v === undefined ? "" : String(v).trim();
    }
    return out;
  });
}

/** Load every known dataset from a folder. Missing file = present:false (UNKNOWN), never an error. */
export function loadExports(dir: string): Map<string, LoadedDataset> {
  if (!existsSync(dir)) throw new Error(`Export folder not found: ${dir}`);
  const files = readdirSync(dir);
  const result = new Map<string, LoadedDataset>();
  for (const spec of DATASETS) {
    const match = files.find((f) => {
      const lower = f.toLowerCase();
      return [".csv", ".json", ".tsv", ".txt"].some((ext) => lower === spec.fileBase + ext);
    });
    if (!match) {
      result.set(spec.key, { spec, present: false, rows: [] });
      continue;
    }
    const buf = readFileSync(join(dir, match));
    const text = buf.toString("utf8");
    const rows = match.toLowerCase().endsWith(".json") ? normaliseRows(JSON.parse(text)) : parseCsv(text);
    result.set(spec.key, { spec, present: true, fileName: match, sha256: sha256(buf), rows });
  }
  return result;
}

export function loadProfile(path: string): RefreshProfile {
  if (!existsSync(path)) throw new Error(`Refresh profile not found: ${path} (create profile.json in the export folder or pass --profile)`);
  const p = JSON.parse(readFileSync(path, "utf8")) as RefreshProfile;
  if (!p.source?.sid || !p.target?.sid) throw new Error("Profile must define source.sid and target.sid");
  p.source.hosts ??= []; p.source.logicalSystems ??= []; p.target.hosts ??= [];
  p.environmentClass ??= "quality";
  return p;
}
