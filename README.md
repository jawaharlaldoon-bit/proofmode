# ProofMode

ProofMode is a Sola-powered audit evidence agent for the Sola Security `$ecur1ty H4ckath0n`.

It turns a plain-English audit request into a source-backed evidence packet across GitHub and AWS through Sola MCP. A deterministic seeded mode remains available as a backup demo path for Okta/GitHub/AWS correlation.

## Demo Request

```text
Prove our GitHub repository and AWS account are audit-ready for production access review.
```

## What It Shows

- Sola MCP queries live GitHub repository, collaborator, branch protection, org member, and secret inventory.
- Sola MCP queries live AWS account, IAM user, access key, password policy, security group, CloudTrail, and GuardDuty evidence.
- Okta remains in the demo model as the optional identity-source expansion path.
- Evidence rows can be redacted before export.
- Exceptions become remediation tasks.

## Run Locally

```bash
npm install
npm run dev
```

Open `http://localhost:3000`.

## Run With Live Sola MCP

Copy `.env.example` to `.env.local`, then set:

```bash
EVIDENCE_MODE=live
SOLA_MCP_SERVER_URL=https://api.sola.security/mcp
SOLA_MCP_ACCESS_TOKEN=<local token only>
SOLA_EXECUTE_SQL_TOOL=execute_sql
SOLA_SQL_ARGUMENT_NAME=query
```

Start the app:

```bash
npm run dev
```

Use `GET /api/sola/tools` to confirm the tool names exposed by the connected Sola workspace. If the SQL tool or argument name differs, update `SOLA_EXECUTE_SQL_TOOL` or `SOLA_SQL_ARGUMENT_NAME`.

## Sola MCP Integration Path

The demo uses `DemoEvidenceAdapter` by default. Live mode uses `SolaMcpAdapter`, which connects to Sola MCP server-side and calls the configured SQL tool. Secrets stay in `.env.local` and are never exposed to the browser.

Included live SQL templates:

- `github_owned_repository`
- `github_repository_collaborator`
- `github_branch_protection`
- `github_organization_member`
- `github_actions_repository_secret`
- `aws_account`
- `aws_iam_user`
- `aws_iam_access_key`
- `aws_iam_account_password_policy`
- `aws_vpc_security_group_rule`
- `aws_cloudtrail_trail`
- `aws_guardduty_detector`

The adapter is intentionally read-only and evidence-first. Sola should remain the cross-domain context layer; ProofMode packages the answer into an auditor-safe workflow.

## Hackathon Positioning

Most security tools tell teams what is risky. ProofMode produces the proof packet they need to send to auditors, customers, and internal stakeholders.

Tagline:

> Audit evidence, from question to proof packet, in under 60 seconds.
