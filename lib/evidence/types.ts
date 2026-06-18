export type SourceSystem = "Okta" | "GitHub" | "AWS" | "Sola";

export type Severity = "PASS" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type AuditRequest = {
  id: string;
  title: string;
  prompt: string;
  submittedBy: string;
};

export type ControlCheck = {
  id: string;
  title: string;
  sourceSystems: SourceSystem[];
  status: "pass" | "fail" | "running";
  description: string;
  solaQueryName: string;
};

export type EvidenceRow = {
  id: string;
  source: SourceSystem;
  label: string;
  observedAt: string;
  sensitivity: "public" | "internal" | "sensitive";
  fields: Record<string, string | number | boolean | null>;
};

export type Finding = {
  id: string;
  title: string;
  severity: Severity;
  score: number;
  summary: string;
  evidenceRowIds: string[];
  mappedTechniques: string[];
};

export type RemediationTask = {
  id: string;
  owner: string;
  system: SourceSystem;
  action: string;
  due: string;
  dryRunCommand: string;
};

export type EvidencePacket = {
  id: string;
  generatedAt: string;
  request: AuditRequest;
  mode: "demo" | "live";
  summary: string;
  checks: ControlCheck[];
  evidenceRows: EvidenceRow[];
  findings: Finding[];
  remediationTasks: RemediationTask[];
  sourceMap: Array<{
    source: SourceSystem;
    records: number;
    purpose: string;
  }>;
};

export interface EvidenceAdapter {
  collectTerminatedUserAccessEvidence(
    request: AuditRequest,
  ): Promise<EvidencePacket>;
}
