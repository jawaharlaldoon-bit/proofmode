import type { AuditRequest, EvidencePacket } from "./types";

export const defaultAuditRequest: AuditRequest = {
  id: "audit-code-cloud-readiness",
  title: "GitHub and AWS audit readiness proof",
  prompt: "Prove our GitHub repository and AWS account are audit-ready for production access review.",
  submittedBy: "Security analyst",
};

export function createDemoPacket(request = defaultAuditRequest): EvidencePacket {
  const generatedAt = "2026-06-17T21:07:00.000Z";

  return {
    id: "packet-2026-06-17-terminated-access",
    generatedAt,
    request,
    mode: "demo",
    summary:
      "ProofMode checked disabled Okta identities against GitHub repository roles and AWS IAM credentials. Four controls passed and two exceptions require remediation before this evidence packet should be sent externally.",
    checks: [
      {
        id: "okta-disabled-source",
        title: "Disabled identities found in Okta",
        sourceSystems: ["Okta"],
        status: "pass",
        description: "Okta is the identity source of truth for terminated and deprovisioned users.",
        solaQueryName: "okta_users_disabled_or_deprovisioned",
      },
      {
        id: "github-org-membership",
        title: "No disabled users retain GitHub org membership",
        sourceSystems: ["Okta", "GitHub"],
        status: "fail",
        description: "Cross-check disabled Okta users against GitHub org membership and repo permissions.",
        solaQueryName: "okta_disabled_to_github_membership",
      },
      {
        id: "github-privileged-repos",
        title: "No disabled users retain production repo write access",
        sourceSystems: ["Okta", "GitHub"],
        status: "fail",
        description: "Identify maintain/admin/write roles on sensitive repositories for disabled identities.",
        solaQueryName: "okta_disabled_to_github_privileged_repos",
      },
      {
        id: "aws-iam-users",
        title: "No disabled users retain AWS IAM users",
        sourceSystems: ["Okta", "AWS"],
        status: "fail",
        description: "Match disabled identities to active AWS IAM users and credential status.",
        solaQueryName: "okta_disabled_to_aws_iam_users",
      },
      {
        id: "aws-access-keys",
        title: "No disabled users have active AWS access keys",
        sourceSystems: ["Okta", "AWS"],
        status: "fail",
        description: "Check access-key age, last used date, and active state for disabled identities.",
        solaQueryName: "okta_disabled_active_aws_keys",
      },
      {
        id: "packet-redaction",
        title: "Evidence packet redaction ready",
        sourceSystems: ["Sola"],
        status: "pass",
        description: "PII, account IDs, ARNs, access keys, and sensitive repository names can be redacted.",
        solaQueryName: "proofmode_redaction_policy",
      },
    ],
    evidenceRows: [
      {
        id: "row-okta-1",
        source: "Okta",
        label: "Disabled identity",
        observedAt: generatedAt,
        sensitivity: "sensitive",
        fields: {
          email: "maya.chen@northstar.example",
          oktaStatus: "DEPROVISIONED",
          department: "Platform Engineering",
          terminatedAt: "2026-05-22",
        },
      },
      {
        id: "row-okta-2",
        source: "Okta",
        label: "Disabled identity",
        observedAt: generatedAt,
        sensitivity: "sensitive",
        fields: {
          email: "aarav.patel@northstar.example",
          oktaStatus: "SUSPENDED",
          department: "Cloud Infrastructure",
          terminatedAt: "2026-06-02",
        },
      },
      {
        id: "row-github-1",
        source: "GitHub",
        label: "GitHub privileged repository grant",
        observedAt: generatedAt,
        sensitivity: "sensitive",
        fields: {
          githubLogin: "mayac",
          matchedEmail: "maya.chen@northstar.example",
          repository: "payments-api",
          permission: "maintain",
          repositoryVisibility: "private",
          branchProtection: "enabled",
        },
      },
      {
        id: "row-github-2",
        source: "GitHub",
        label: "GitHub safe comparison row",
        observedAt: generatedAt,
        sensitivity: "internal",
        fields: {
          githubLogin: "nora-kim",
          matchedEmail: "nora.kim@northstar.example",
          repository: "docs-handbook",
          permission: "read",
          oktaStatus: "ACTIVE",
        },
      },
      {
        id: "row-aws-1",
        source: "AWS",
        label: "Active IAM access key for disabled user",
        observedAt: generatedAt,
        sensitivity: "sensitive",
        fields: {
          userName: "aarav.patel",
          matchedEmail: "aarav.patel@northstar.example",
          arn: "arn:aws:iam::483920184722:user/prod-aarav-patel",
          accessKeyId: "AKIA7EXAMPLEKEY2026",
          keyStatus: "Active",
          lastUsed: "2026-06-16",
        },
      },
      {
        id: "row-aws-2",
        source: "AWS",
        label: "MFA policy baseline",
        observedAt: generatedAt,
        sensitivity: "internal",
        fields: {
          policy: "DenyConsoleWithoutMFA",
          scope: "ProductionAdminRole",
          status: "attached",
          exceptions: 0,
        },
      },
    ],
    findings: [
      {
        id: "finding-github-maintain",
        title: "Disabled Okta user retains GitHub maintain access",
        severity: "CRITICAL",
        score: 96,
        summary:
          "Maya Chen is deprovisioned in Okta but still has maintain access to a private production repository.",
        evidenceRowIds: ["row-okta-1", "row-github-1"],
        mappedTechniques: ["MITRE T1078", "MITRE T1098", "MITRE T1531"],
      },
      {
        id: "finding-aws-active-key",
        title: "Suspended user retains active AWS access key",
        severity: "HIGH",
        score: 88,
        summary:
          "Aarav Patel is suspended in Okta but still has an active AWS IAM access key used within the last 24 hours.",
        evidenceRowIds: ["row-okta-2", "row-aws-1"],
        mappedTechniques: ["MITRE T1078", "MITRE T1552"],
      },
    ],
    remediationTasks: [
      {
        id: "task-github-remove",
        owner: "AppSec",
        system: "GitHub",
        action:
          "Remove mayac from payments-api maintainers and review recent pushes since termination.",
        due: "P0 - today",
        dryRunCommand:
          "gh api -X DELETE /repos/northstar/payments-api/collaborators/mayac --dry-run",
      },
      {
        id: "task-aws-disable-key",
        owner: "Cloud Security",
        system: "AWS",
        action:
          "Deactivate AKIA7EXAMPLEKEY2026 and rotate any secrets touched by aarav.patel.",
        due: "P0 - today",
        dryRunCommand:
          "aws iam update-access-key --user-name aarav.patel --access-key-id AKIA7EXAMPLEKEY2026 --status Inactive --dry-run",
      },
    ],
    sourceMap: [
      {
        source: "Okta",
        records: 42,
        purpose: "Identity lifecycle status and termination source of truth.",
      },
      {
        source: "GitHub",
        records: 318,
        purpose: "Organization membership, repository roles, and production code access.",
      },
      {
        source: "AWS",
        records: 127,
        purpose: "IAM users, access keys, MFA controls, and production infrastructure access.",
      },
      {
        source: "Sola",
        records: 6,
        purpose: "Cross-source correlation, evidence timestamps, and audit packet traceability.",
      },
    ],
  };
}
