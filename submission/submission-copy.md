# Submission Copy

## Short Description

ProofMode is a Sola-powered audit evidence agent that turns auditor questions into live, redacted, source-backed evidence packets across GitHub and AWS.

## Long Description

Security teams lose days answering the same audit questions: prove MFA is enforced, prove ex-employees lost access, prove production code is protected, prove privileged cloud access is controlled. The work is not hard because it is strategic. It is hard because evidence lives across identity providers, code platforms, cloud consoles, screenshots, spreadsheets, and tickets.

ProofMode makes audit evidence collection boring in the best possible way.

An analyst enters a plain-English audit request like "Prove our GitHub repository and AWS account are audit-ready for production access review." ProofMode maps the request to a set of security controls, queries Sola-connected data sources, and produces an auditor-safe evidence packet with pass/fail status, exact source rows, timestamps, redactions, exceptions, and remediation tasks.

The current live build connects to Sola MCP for GitHub and AWS. It checks repository security posture, branch protection, elevated collaborators, organization 2FA evidence, repository secrets inventory, IAM users, IAM access keys, password policy evidence, public security group exposure, CloudTrail logging, and GuardDuty detector status. Okta is kept as the next identity-source expansion path and as part of the deterministic fallback demo data.

Unlike a dashboard that only shows risk, ProofMode produces the thing security teams actually need to send: a clean evidence bundle that explains what was checked, where the proof came from, what passed, what failed, and who needs to fix each exception.

The agent uses Sola MCP as the contextual data layer and keeps AI usage intentionally low. Deterministic control mappings and SQL templates perform the evidence checks, while AI can optionally classify audit requests and summarize results in human language.

The result: audit response time drops from hours or days to under a minute, without hiding the underlying proof.

## Featured Image Prompt

A crisp product screenshot-style image of a security audit evidence dashboard named ProofMode. Show a professional SOC interface with GitHub, AWS, and Sola source badges, a redacted evidence packet, live cloud findings, and a remediation queue. Clean enterprise security design, realistic UI, no cartoon style, no code exploit imagery, no dark hacker aesthetic.

## Demo Talking Points

- Built for boring security work: audit evidence collection.
- Uses Sola as the cross-domain context layer.
- Works across identity, code, and cloud sources.
- Produces source-backed proof, not just recommendations.
- Redaction makes the output safe to share.
- Exceptions become fix tasks immediately.
