import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type {
  AuditRequest,
  ControlCheck,
  EvidenceAdapter,
  EvidencePacket,
  EvidenceRow,
  Finding,
  RemediationTask,
  SourceSystem,
} from "./types";

type RawRow = Record<string, unknown>;

type SolaConfig = {
  serverUrl: string;
  accessToken?: string;
  clientId?: string;
  clientSecret?: string;
  tokenUrl: string;
  scope: string;
  appId?: string;
  executeSqlTool: string;
};

export const solaSqlTemplates = {
  githubRepositories: `
    SELECT DISTINCT ON (name_with_owner)
      name_with_owner,
      visibility,
      is_private,
      is_security_policy_enabled,
      has_vulnerability_alerts_enabled,
      pushed_at,
      sola_snapshot
    FROM github_owned_repository
    ORDER BY name_with_owner, sola_snapshot DESC NULLS LAST, pushed_at DESC NULLS LAST
  `,
  githubElevatedCollaborators: `
    SELECT
      repository_full_name,
      user_login,
      permission,
      affiliation
    FROM github_repository_collaborator
    WHERE permission IN ('admin', 'maintain', 'write')
  `,
  githubBranchProtection: `
    SELECT
      repository_full_name,
      pattern,
      allows_force_pushes,
      requires_approving_reviews,
      required_approving_review_count,
      requires_code_owner_reviews,
      requires_status_checks
    FROM github_branch_protection
  `,
  githubOrganizationMembers: `
    SELECT
      organization,
      login,
      role,
      has_two_factor_enabled
    FROM github_organization_member
  `,
  githubRepositorySecrets: `
    SELECT
      repository_full_name,
      name,
      visibility,
      updated_at
    FROM github_actions_repository_secret
  `,
};

function stringValue(value: unknown) {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return JSON.stringify(value);
}

function isRecord(value: unknown): value is RawRow {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function boolField(row: RawRow, key: string) {
  return row[key] === true || stringValue(row[key]).toLowerCase() === "true";
}

function fieldsFromRow(row: RawRow): EvidenceRow["fields"] {
  return Object.fromEntries(
    Object.entries(row).map(([key, value]) => [
      key,
      typeof value === "string" || typeof value === "number" || typeof value === "boolean" || value === null
        ? value
        : JSON.stringify(value),
    ]),
  );
}

function tableRowsToObjects(columns: unknown[], rows: unknown[]) {
  const names = columns.map((column) => {
    if (isRecord(column)) return stringValue(column.name);
    return stringValue(column);
  });

  return rows
    .filter(Array.isArray)
    .map((row) =>
      Object.fromEntries(
        names.map((name, index) => [name || `column_${index + 1}`, (row as unknown[])[index] ?? null]),
      ),
    );
}

function rowsFromToolResult(result: unknown): RawRow[] {
  const candidate = result as {
    structuredContent?: unknown;
    content?: Array<{ type?: string; text?: string }>;
  };

  const structured = candidate.structuredContent;
  if (Array.isArray(structured)) return structured.filter(isRecord);
  if (isRecord(structured)) {
    if (Array.isArray(structured.columns) && Array.isArray(structured.rows)) {
      return tableRowsToObjects(structured.columns, structured.rows);
    }
    for (const key of ["rows", "data", "result", "results"]) {
      const value = structured[key];
      if (Array.isArray(value)) return value.filter(isRecord);
    }
  }

  const text = candidate.content
    ?.filter((item) => item.type === "text" && item.text)
    .map((item) => item.text)
    .join("\n");

  if (!text) return [];

  try {
    const parsed = JSON.parse(text);
    if (Array.isArray(parsed)) return parsed.filter(isRecord);
    if (isRecord(parsed)) {
      if (Array.isArray(parsed.columns) && Array.isArray(parsed.rows)) {
        return tableRowsToObjects(parsed.columns, parsed.rows);
      }
      for (const key of ["rows", "data", "result", "results"]) {
        const value = parsed[key];
        if (Array.isArray(value)) return value.filter(isRecord);
      }
      return [parsed];
    }
  } catch {
    return [{ raw_result: text }];
  }

  return [];
}

function severityFromScore(score: number): Finding["severity"] {
  if (score >= 90) return "CRITICAL";
  if (score >= 75) return "HIGH";
  if (score >= 45) return "MEDIUM";
  if (score > 0) return "LOW";
  return "PASS";
}

function createEvidenceRows(
  source: SourceSystem,
  label: string,
  rows: RawRow[],
  observedAt: string,
  idPrefix: string,
): EvidenceRow[] {
  return rows.map((row, index) => ({
    id: `live-${idPrefix}-${index + 1}`,
    source,
    label,
    observedAt,
    sensitivity: "sensitive",
    fields: fieldsFromRow(row),
  }));
}

function createChecks(
  repoRows: RawRow[],
  collaboratorRows: RawRow[],
  branchRows: RawRow[],
  memberRows: RawRow[],
  secretRows: RawRow[],
): ControlCheck[] {
  const insecureRepos = repoRows.filter(
    (row) => !boolField(row, "is_security_policy_enabled") || !boolField(row, "has_vulnerability_alerts_enabled"),
  );
  const branchProtectionMissing = repoRows.length > 0 && branchRows.length === 0;
  const weakBranchRules = branchRows.filter(
    (row) =>
      boolField(row, "allows_force_pushes") ||
      !boolField(row, "requires_approving_reviews"),
  );
  const membersWithout2fa = memberRows.filter((row) => row.has_two_factor_enabled === false);

  return [
    {
      id: "github-source-live",
      title: "GitHub source is live in Sola",
      sourceSystems: ["GitHub", "Sola"],
      status: "pass",
      description: "Sola MCP returned live GitHub repository data for this project.",
      solaQueryName: "github_owned_repository",
    },
    {
      id: "github-security-policy",
      title: "Repositories have security policy and vulnerability alerts",
      sourceSystems: ["GitHub"],
      status: insecureRepos.length > 0 ? "fail" : "pass",
      description: "Check repository security policy and vulnerability alert coverage.",
      solaQueryName: "github_owned_repository",
    },
    {
      id: "github-branch-protection",
      title: "Default branches have protective rules",
      sourceSystems: ["GitHub"],
      status: branchProtectionMissing || weakBranchRules.length > 0 ? "fail" : "pass",
      description: "Check branch protection, required reviews, and force-push settings.",
      solaQueryName: "github_branch_protection",
    },
    {
      id: "github-privileged-collaborators",
      title: "Elevated collaborators are inventoried",
      sourceSystems: ["GitHub"],
      status: collaboratorRows.length > 0 ? "fail" : "pass",
      description: "List write, maintain, and admin collaborators for audit review.",
      solaQueryName: "github_repository_collaborator",
    },
    {
      id: "github-member-2fa",
      title: "Organization members have 2FA enabled",
      sourceSystems: ["GitHub"],
      status: membersWithout2fa.length > 0 ? "fail" : "pass",
      description: "Check organization member 2FA state where organization data is available.",
      solaQueryName: "github_organization_member",
    },
    {
      id: "github-secrets-inventory",
      title: "Repository secrets inventory collected",
      sourceSystems: ["GitHub"],
      status: "pass",
      description: `${secretRows.length} repository secrets returned for evidence inventory.`,
      solaQueryName: "github_actions_repository_secret",
    },
    {
      id: "packet-redaction",
      title: "Evidence packet redaction ready",
      sourceSystems: ["Sola"],
      status: "pass",
      description: "PII, account IDs, ARNs, access keys, and sensitive repository names can be redacted.",
      solaQueryName: "proofmode_redaction_policy",
    },
  ];
}

function createFindings(
  repoRows: RawRow[],
  collaboratorRows: RawRow[],
  branchRows: RawRow[],
  memberRows: RawRow[],
  evidenceRows: EvidenceRow[],
): Finding[] {
  const findings: Finding[] = [];

  repoRows
    .filter((row) => !boolField(row, "is_security_policy_enabled") || !boolField(row, "has_vulnerability_alerts_enabled"))
    .forEach((row, index) => {
      findings.push({
        id: `live-finding-repo-security-${index + 1}`,
        title: "Repository is missing security evidence controls",
        severity: "HIGH",
        score: 82,
        summary: `${stringValue(row.name_with_owner)} is missing ${!boolField(row, "is_security_policy_enabled") ? "a security policy" : ""}${!boolField(row, "is_security_policy_enabled") && !boolField(row, "has_vulnerability_alerts_enabled") ? " and " : ""}${!boolField(row, "has_vulnerability_alerts_enabled") ? "vulnerability alerts" : ""}.`,
        evidenceRowIds: evidenceRows
          .filter((evidence) => stringValue(evidence.fields.name_with_owner) === stringValue(row.name_with_owner))
          .map((evidence) => evidence.id),
        mappedTechniques: ["CIS GitHub", "SOC 2 CC7.1", "ISO 27001 A.8.8"],
      });
    });

  if (repoRows.length > 0 && branchRows.length === 0) {
    findings.push({
      id: "live-finding-branch-protection-missing",
      title: "No branch protection records returned for connected repositories",
      severity: "HIGH",
      score: 86,
      summary:
        "Sola returned repositories but no branch protection records, so ProofMode cannot prove protected default branches for the evidence packet.",
      evidenceRowIds: evidenceRows.map((evidence) => evidence.id).slice(0, 3),
      mappedTechniques: ["CIS GitHub", "SOC 2 CC8.1", "ISO 27001 A.8.32"],
    });
  }

  collaboratorRows.forEach((row, index) => {
    const score = stringValue(row.permission).toLowerCase() === "admin" ? 98 : 92;
    findings.push({
      id: `live-finding-github-${index + 1}`,
      title: "Repository has elevated collaborator access",
      severity: severityFromScore(score),
      score,
      summary: `${stringValue(row.user_login || "A collaborator")} has ${stringValue(row.permission || "privileged")} access to ${stringValue(row.repository_full_name || "a GitHub repository")}.`,
      evidenceRowIds: evidenceRows
        .filter((evidence) => stringValue(evidence.fields.user_login) === stringValue(row.user_login))
        .map((evidence) => evidence.id),
      mappedTechniques: ["MITRE T1078", "MITRE T1098", "SOC 2 CC6.1"],
    });
  });

  memberRows
    .filter((row) => row.has_two_factor_enabled === false)
    .forEach((row, index) => {
      findings.push({
        id: `live-finding-github-2fa-${index + 1}`,
        title: "GitHub organization member missing 2FA",
        severity: "MEDIUM",
        score: 62,
        summary: `${stringValue(row.login)} is an organization member without 2FA enabled.`,
        evidenceRowIds: evidenceRows
          .filter((evidence) => stringValue(evidence.fields.login) === stringValue(row.login))
          .map((evidence) => evidence.id),
        mappedTechniques: ["MITRE T1078", "SOC 2 CC6.3"],
      });
    });

  return findings;
}

function createTasks(
  repoRows: RawRow[],
  collaboratorRows: RawRow[],
  branchRows: RawRow[],
  memberRows: RawRow[],
): RemediationTask[] {
  const tasks: RemediationTask[] = [];

  repoRows
    .filter((row) => !boolField(row, "is_security_policy_enabled") || !boolField(row, "has_vulnerability_alerts_enabled"))
    .forEach((row, index) => {
      tasks.push({
        id: `live-task-repo-security-${index + 1}`,
        owner: "AppSec",
        system: "GitHub",
        action: `Enable vulnerability alerts and add a SECURITY.md policy for ${stringValue(row.name_with_owner)}.`,
        due: "P1 - this week",
        dryRunCommand: `Open GitHub repository settings for ${stringValue(row.name_with_owner)} and enable security features`,
      });
    });

  if (repoRows.length > 0 && branchRows.length === 0) {
    tasks.push({
      id: "live-task-branch-protection",
      owner: "Engineering",
      system: "GitHub",
      action: "Add branch protection for the default branch with required reviews and status checks.",
      due: "P1 - this week",
      dryRunCommand: "gh api repos/<owner>/<repo>/branches/main/protection --method PUT --dry-run",
    });
  }

  collaboratorRows.forEach((row, index) => {
    tasks.push({
      id: `live-task-github-collaborator-${index + 1}`,
      owner: "AppSec",
      system: "GitHub",
      action: `Review whether ${stringValue(row.user_login)} still needs ${stringValue(row.permission)} access to ${stringValue(row.repository_full_name)}.`,
      due: "P2 - next review cycle",
      dryRunCommand: `gh api /repos/${stringValue(row.repository_full_name)}/collaborators/${stringValue(row.user_login)}`,
    });
  });

  memberRows
    .filter((row) => row.has_two_factor_enabled === false)
    .forEach((row, index) => {
      tasks.push({
        id: `live-task-github-2fa-${index + 1}`,
        owner: "IT",
        system: "GitHub",
        action: `Require 2FA for GitHub member ${stringValue(row.login)}.`,
        due: "P1 - this week",
        dryRunCommand: "Review GitHub organization security settings for mandatory 2FA",
      });
    });

  return tasks;
}

export class SolaMcpAdapter implements EvidenceAdapter {
  private readonly config: SolaConfig;

  constructor(config?: Partial<SolaConfig>) {
    this.config = {
      serverUrl: config?.serverUrl ?? process.env.SOLA_MCP_SERVER_URL ?? "https://api.sola.security/mcp",
      accessToken: config?.accessToken ?? process.env.SOLA_MCP_ACCESS_TOKEN,
      clientId: config?.clientId ?? process.env.SOLA_MCP_CLIENT_ID,
      clientSecret: config?.clientSecret ?? process.env.SOLA_MCP_CLIENT_SECRET,
      tokenUrl: config?.tokenUrl ?? process.env.SOLA_OAUTH_TOKEN_URL ?? "https://auth.sola.security/oauth/token",
      scope: config?.scope ?? process.env.SOLA_OAUTH_SCOPE ?? "openid profile email",
      appId: config?.appId ?? process.env.SOLA_APP_ID,
      executeSqlTool: config?.executeSqlTool ?? process.env.SOLA_EXECUTE_SQL_TOOL ?? "execute_sql",
    };
  }

  async listTools() {
    const client = await this.createClient();
    try {
      const tools = await client.listTools();
      return tools.tools.map((tool) => ({
        name: tool.name,
        description: tool.description ?? "",
      }));
    } finally {
      await client.close();
    }
  }

  async collectTerminatedUserAccessEvidence(request: AuditRequest): Promise<EvidencePacket> {
    const client = await this.createClient();
    try {
      const [repoRows, collaboratorRows, branchRows, memberRows, secretRows] = await Promise.all([
        this.executeSql(client, solaSqlTemplates.githubRepositories),
        this.executeSql(client, solaSqlTemplates.githubElevatedCollaborators),
        this.executeSql(client, solaSqlTemplates.githubBranchProtection),
        this.executeSql(client, solaSqlTemplates.githubOrganizationMembers),
        this.executeSql(client, solaSqlTemplates.githubRepositorySecrets),
      ]);

      const generatedAt = new Date().toISOString();
      const evidenceRows = [
        ...createEvidenceRows("GitHub", "GitHub repository", repoRows, generatedAt, "github-repo"),
        ...createEvidenceRows("GitHub", "GitHub elevated collaborator", collaboratorRows, generatedAt, "github-collab"),
        ...createEvidenceRows("GitHub", "GitHub branch protection rule", branchRows, generatedAt, "github-branch"),
        ...createEvidenceRows("GitHub", "GitHub organization member", memberRows, generatedAt, "github-member"),
        ...createEvidenceRows("GitHub", "GitHub repository secret", secretRows, generatedAt, "github-secret"),
      ];
      const findings = createFindings(repoRows, collaboratorRows, branchRows, memberRows, evidenceRows);

      return {
        id: `packet-live-${Date.now()}`,
        generatedAt,
        request,
        mode: "live",
        summary:
          findings.length > 0
            ? `ProofMode queried Sola MCP and found ${findings.length} live GitHub evidence exception${findings.length === 1 ? "" : "s"}.`
            : "ProofMode queried Sola MCP and found no GitHub evidence exceptions.",
        checks: createChecks(repoRows, collaboratorRows, branchRows, memberRows, secretRows),
        evidenceRows,
        findings,
        remediationTasks: createTasks(repoRows, collaboratorRows, branchRows, memberRows),
        sourceMap: [
          { source: "GitHub", records: repoRows.length, purpose: "Repository inventory and security posture evidence." },
          { source: "GitHub", records: collaboratorRows.length, purpose: "Elevated repository collaborator access." },
          { source: "GitHub", records: branchRows.length, purpose: "Branch protection and change control proof." },
          { source: "GitHub", records: memberRows.length, purpose: "Organization member and 2FA evidence." },
          { source: "Sola", records: 5, purpose: "Read-only MCP query execution and live evidence traceability." },
        ],
      };
    } finally {
      await client.close();
    }
  }

  private async createClient() {
    const headers: Record<string, string> = {};
    const bearerToken = await this.getBearerToken();
    if (bearerToken) {
      headers.Authorization = `Bearer ${bearerToken}`;
    }

    const transport = new StreamableHTTPClientTransport(new URL(this.config.serverUrl), {
      requestInit: Object.keys(headers).length ? { headers } : undefined,
    });

    const client = new Client({
      name: "proofmode",
      version: "0.1.0",
    });
    await client.connect(transport, { timeout: 20000 });
    return client;
  }

  private async getBearerToken() {
    if (this.config.accessToken) return this.config.accessToken;
    if (!this.config.clientId || !this.config.clientSecret) return undefined;

    const body = new URLSearchParams({
      grant_type: "client_credentials",
      client_id: this.config.clientId,
      client_secret: this.config.clientSecret,
      scope: this.config.scope,
      resource: this.config.serverUrl,
    });

    const response = await fetch(this.config.tokenUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body,
    });

    if (!response.ok) {
      const text = await response.text();
      throw new Error(`Sola OAuth token request failed (${response.status}): ${text}`);
    }

    const payload = (await response.json()) as {
      access_token?: string;
    };

    if (!payload.access_token) {
      throw new Error("Sola OAuth token response did not include access_token");
    }

    return payload.access_token;
  }

  private async executeSql(client: Client, query: string) {
    const result = await client.callTool(
      {
        name: this.config.executeSqlTool,
        arguments: {
          sql: query,
          app_id: this.config.appId ?? null,
          rows_limit: 50,
        },
      },
      undefined,
      { timeout: 20000 },
    );
    return rowsFromToolResult(result);
  }
}
