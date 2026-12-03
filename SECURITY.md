# Security policy

## Supported versions

Security fixes are applied to the latest revision on the default branch. Older
releases and private deployment modifications are not supported.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting feature for this repository.
If private reporting is unavailable, contact the maintainer through the GitHub
profile associated with the repository and request a private reporting channel.

Include the affected component and version, impact, reproduction steps, and any
suggested mitigation. Do not include live credentials, third-party target data, or
personal information. Please do not open a public issue or publish exploit details
before the report has been reviewed and a fix can be coordinated.

You should receive an acknowledgement within seven days. Validation and disclosure
timelines depend on the scope and complexity of the report.

## Scope of this policy

This policy covers vulnerabilities in Recon ASM itself. It does not authorize
testing of third-party bug-bounty targets, public demo systems, deployments operated
by other users, or infrastructure referenced by scanner output. Follow the relevant
program rules and obtain explicit authorization before sending traffic to any
target.

## Deployment responsibility

Recon ASM stores sensitive reconnaissance metadata and processes untrusted network
content. Operators are responsible for access control, network isolation, secret
management, updates, backups, and compliance with program rules. Review the
[security and recovery runbook](ops/SECURITY.md) before deploying the platform.
