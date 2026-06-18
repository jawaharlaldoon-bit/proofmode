# Security Policy

## Reporting A Vulnerability

Please report suspected vulnerabilities privately by opening a GitHub security advisory for this repository or by contacting the project maintainer directly.

Do not publish exploit details in public issues. Include:

- Affected file or workflow
- Impact summary
- Reproduction steps
- Suggested remediation, if known

## Supported Scope

ProofMode is a hackathon project that demonstrates Sola-backed audit evidence collection. The app is designed for read-only evidence workflows and should not be used to store production secrets.

## Data Handling

ProofMode redacts sensitive evidence fields by default, including emails, AWS account IDs, ARNs, access key IDs, and sensitive repository names.
