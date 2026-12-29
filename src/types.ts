export type Severity = "critical" | "high" | "medium" | "low";
export type CheckStatus = "pass" | "fail" | "unknown" | "accepted";
export type Verdict = "SAFE-TO-OPEN" | "OPEN-WITH-CAUTION" | "DO-NOT-OPEN" | "INCOMPLETE";
export type Row = Record<string, string>;

export interface AcceptedRisk {
  checkId: string;
  /** Optional substring; when set, only findings whose evidence contains it are accepted. */
  match?: string;
  reason: string;
  /** ISO date (YYYY-MM-DD). The acceptance is void after this date. */
  expires: string;
}

export interface RefreshProfile {
  source: { sid: string; hosts: string[]; logicalSystems: string[] };
  target: { sid: string; hosts: string[]; logicalSystems?: string[] };
  environmentClass: "production" | "quality" | "development" | "sandbox" | "training";
  allowedExternalHosts?: string[];
  allowedMailDomains?: string[];
  /** block-external (default): any active external mail routing fails. allow-listed: only allowedMailDomains may pass. allow: no mail-node failure. */
  mailPolicy?: "block-external" | "allow-listed" | "allow";
  /** no-released (default): released periodic jobs fail unless in allowedJobs. allow: no failure. */
  jobPolicy?: "no-released" | "allow";
  allowedJobs?: string[];
  thresholds?: {
    maxUnlockedDialogUsersNotReset?: number;
    maxQueuedExternalMail?: number;
  };
  acceptedRisks?: AcceptedRisk[];
}

export interface DatasetSpec {
  key: string;
  fileBase: string;
  source: string;
  columns: string[];
  keyColumns: string[];
  required: boolean;
}

export interface LoadedDataset {
  spec: DatasetSpec;
  present: boolean;
  fileName?: string;
  sha256?: string;
  rows: Row[];
}

export interface Finding {
  evidence: string;
  accepted?: boolean;
  acceptanceNote?: string;
}

export interface CheckResult {
  id: string;
  title: string;
  severity: Severity;
  status: CheckStatus;
  transaction: string;
  remediation: string;
  dataset: string;
  findings: Finding[];
  /** Why the check could not run, when status is unknown. */
  unknownReason?: string;
}

export interface DiffEntry {
  dataset: string;
  kind: "added" | "removed" | "changed";
  key: string;
  detail: string;
  /** True when this looks like baseline configuration that should have been restored after the refresh. */
  restorationCandidate: boolean;
  /** True when the post-refresh row references the source/production system. */
  contamination: boolean;
}

export interface AnalysisResult {
  tool: string;
  version: string;
  asOf: string;
  verdict: Verdict;
  verdictReason: string;
  profile: RefreshProfile;
  anonymised: boolean;
  inputs: { dataset: string; fileName: string | null; present: boolean; rows: number; sha256: string | null }[];
  checks: CheckResult[];
  summary: Record<CheckStatus, number> & { criticalFailures: number; highFailures: number };
  checklist: { order: number; severity: Severity | "unknown"; action: string; transaction: string; checkId: string }[];
  diff?: DiffEntry[];
  expiredAcceptances: string[];
}
