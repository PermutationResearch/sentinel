# Change Management Policy

**Document Owner:** Engineering Lead
**Last Reviewed:** 2026-05-15
**Review Cadence:** Quarterly
**SOC 2 Mapping:** CC8.1

---

## 1. Purpose

All changes to production systems follow a controlled process that ensures review, testing, approval, and traceability. This policy applies to code changes, infrastructure changes, configuration changes, and dependency updates.

## 2. Change Categories

| Category | Examples | Approval Required | Review Required |
|----------|---------|-------------------|-----------------|
| **Standard** | Feature code, bug fix, UI change | 1 reviewer | PR review + CI pass |
| **Infrastructure** | Docker config, env vars, deploy scripts, database migrations | 1 reviewer + deploy owner | PR review + CI pass + staging test |
| **Emergency** | Active incident hotfix, security patch for exploited vulnerability | Post-hoc review within 24h | Deploy first, PR review after |
| **Configuration** | Feature flags, rate limit thresholds, tenant policy changes | Self-approved with audit log | Logged via admin audit middleware |

## 3. Standard Change Process

### 3.1 Development

1. Create a feature branch from `main`
2. Implement changes with appropriate test coverage
3. Ensure all existing tests pass locally (`npx tsx --test`)
4. Ensure TypeScript compiles cleanly (`npx tsc --noEmit`)

### 3.2 Pull Request

Every PR must include:
- **Title:** Clear description of what changed and why
- **Description:** Context, approach, trade-offs considered
- **Test evidence:** Test output, manual verification steps, or screenshots
- **Breaking changes:** Explicitly called out if any

### 3.3 Code Review

- At least one reviewer must approve before merge
- Reviewer checks: correctness, security implications, test coverage, performance impact
- Security-sensitive changes (auth, crypto, data handling) require explicit security review notation
- Reviewer must have no conflicts of interest (not the same person who wrote the code, except for solo founder — see Section 7)

### 3.4 CI Pipeline

The CI pipeline (`/.github/workflows/ci.yml`) runs automatically on every PR:
- TypeScript compilation check
- Full test suite execution
- CodeQL static analysis (`.github/workflows/codeql.yml`)
- Dependency vulnerability scan

PRs cannot merge with failing CI checks.

### 3.5 Deployment

- Merges to `main` trigger deployment to production
- Deployments are logged with commit SHA, deployer identity, and timestamp
- Rollback procedure: revert the merge commit and redeploy

## 4. Emergency Change Process

When an active incident requires immediate deployment:

1. **Deploy the fix** directly to production
2. **Create the PR** retroactively within 4 hours
3. **Complete code review** within 24 hours
4. **Document the emergency** in the post-incident report
5. **Log the event** via `POST /admin/compliance/audit` with type `policy-update`

Emergency changes are flagged in the compliance audit log for quarterly review.

## 5. Configuration Changes

Changes made through admin API endpoints (`/admin/*`) are:
- Authenticated via `ADMIN_API_KEY` with constant-time comparison
- Logged by the admin audit middleware (structured JSON + hash-chained audit log)
- Traceable by request ID, source IP, timestamp, and operation

This includes: tenant policy updates, threat intel IOC additions, reputation overrides, and compliance audit events.

## 6. Dependency Management

- Dependencies are pinned via `package-lock.json`
- Dependabot / `npm audit` alerts are triaged weekly
- Critical vulnerability patches are treated as emergency changes
- Major version upgrades require a dedicated PR with migration testing

## 7. Solo Founder Exception

While the team is a single person:
- Self-review is permitted with a mandatory 1-hour cooling period before merge
- All changes still require CI pass
- All admin operations are audit-logged
- This exception is revoked when team size reaches 2+ engineers

## 8. Audit Trail

The following artifacts provide a complete change audit trail:

| Artifact | Location | Retention |
|----------|----------|-----------|
| Git commit history | GitHub repository | Permanent |
| PR reviews and approvals | GitHub pull requests | Permanent |
| CI/CD pipeline runs | GitHub Actions | 90 days (GitHub default) |
| CodeQL security analysis | GitHub Security tab | Permanent |
| Admin operation audit log | `data/compliance-audit-log.json` (hash-chained) | Permanent |
| Structured application logs | Stdout JSON (Pino) → log aggregator | 90 days minimum |

## 9. Document History

| Date | Change | Author |
|------|--------|--------|
| 2026-05-15 | Initial version | Engineering Lead |
