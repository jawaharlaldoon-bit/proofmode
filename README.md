# ProofMode

ProofMode is a Sola-powered audit evidence agent for the Sola Security `$ecur1ty H4ckath0n`.

It turns a plain-English audit request into a source-backed evidence packet across Okta, GitHub, and AWS. The MVP ships with deterministic seeded data for a reliable one-minute demo and a `SolaMcpAdapter` path for wiring live Sola MCP queries.

## Demo Request

```text
Prove terminated users cannot access production code or cloud infrastructure.
```

## What It Shows

- Okta is used as the identity source of truth for terminated users.
- GitHub repository roles are checked for lingering write, maintain, or admin access.
- AWS IAM users and active access keys are checked for disabled identities.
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

Included SQL templates:

- `okta_users_disabled_or_deprovisioned`
- `okta_disabled_to_github_membership`
- `okta_disabled_to_github_privileged_repos`
- `okta_disabled_to_aws_iam_users`
- `okta_disabled_active_aws_keys`

The adapter is intentionally read-only and evidence-first. Sola should remain the cross-domain context layer; ProofMode packages the answer into an auditor-safe workflow.

## Hackathon Positioning

Most security tools tell teams what is risky. ProofMode produces the proof packet they need to send to auditors, customers, and internal stakeholders.

Tagline:

> Audit evidence, from question to proof packet, in under 60 seconds.
