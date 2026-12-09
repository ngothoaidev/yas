# Security Governance

## Ownership

CI/CD workflows, security policies, validation scripts,
dependency configuration and container build definitions
are owned by the repository maintainer through CODEOWNERS.

## Branch Protection

- Main and develop require pull requests.
- Force pushes and branch deletion are prohibited.
- Branch protection applies to administrators.
- Conversations must be resolved before merging.
- Required status checks are pending CI finalization.

## Security Gates

Development uses progressive dependency security enforcement.
Production requires strict enforcement.

- Critical vulnerabilities are always blocked.
- High vulnerabilities require explicit approval in development.
- Production does not accept High or Critical exceptions.
- Scanner failures and malformed reports fail closed.
- Container images must pass strict Trivy scanning.
- Synthetic reports must never authorize image publishing.

## Vulnerability Exception Management

An exception must specify:

- Vulnerability ID
- Package and exact version
- Affected Maven projects
- Severity
- Target environment
- Approval status
- Justification
- Approver
- Expiration date

Pending or expired exceptions do not authorize a release.
Remediated exceptions must be removed from the policy.

## Current Security Baseline

Verified by GitHub Actions run 47681022202:

- Maven projects scanned: 21
- Critical vulnerability IDs: 0
- High vulnerability IDs: 12
- Project-level findings: 16
- Approved exceptions: 0
- Overall vulnerability reduction: 94.89%

## Changes to Security Controls

Changes to security policies, validators, scanner configuration
and release workflows must be submitted through a pull request.

The author must document the reason, security impact,
validation results and rollback strategy.

## Current Limitations

This is a single-maintainer repository.

CODEOWNERS identifies ownership but does not currently enforce
independent approval. Required reviewer counts remain zero
until an independent trusted reviewer is available.

Required status checks and remote release verification
are not yet finalized.

Production publishing remains blocked by unresolved
dependency security findings.
