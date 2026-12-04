# Security and quality report

## Tool integration

The three tools run in `.github/workflows/security.yml`, not in `ci.yml`: on push and pull
request to `master`, **every Monday** (vulnerabilities published after a commit are caught
without a new commit) and on demand. Each job skips with a notice when its token is missing,
so the build never depends on an external account. Third-party actions are pinned to commit
SHAs.

| Tool | How | Gate |
|---|---|---|
| **GitGuardian** | `ggshield-action` scans the commits of each push or PR (`fetch-depth: 0`); the GitHub App lets the dashboard scan the whole history | any secret |
| **Snyk** | CLI: `snyk test` on `pom.xml` (transitive dependencies included) and `snyk container test` on the built image; `snyk monitor` records master on the dashboard | High/Critical |
| **SonarQube Cloud** | Maven scanner after `verify`, importing JaCoCo coverage; *Automatic Analysis* is off | quality gate |

Tokens are repository secrets (`GITGUARDIAN_API_KEY`, `SNYK_TOKEN`, `SONAR_TOKEN`).

## Security findings

- **GitGuardian**: no secret in CI. The history scan raised **2 incidents**, both resolved
  as test credentials: the real `.env` was never committed; flagged values are placeholders
  (`.env.example`) and test keys.
- **Snyk**: **7 vulnerabilities (4 Critical, 3 High)**, all in the PostgreSQL JDBC driver
  42.7.14 managed by Spring Boot 4.2.0 (SQL injection, replay, failing open). Fixed by
  overriding `postgresql.version` to **42.7.15**, verified with `dependency:tree` and the
  integration tests on PostgreSQL. **Dependabot's gate was green**: GitHub's advisory database
  did not list them yet. The first image scan (Alpine, JRE, jar) found nothing.
- **SonarQube**: 23 "vulnerabilities", mostly the workflows: 17 actions referenced by a
  movable tag (now pinned to SHAs, the version kept in a comment for Dependabot), `curl`
  allowed to follow redirects to HTTP (now `--proto '=https'`), and a `workflow_run` checkout
  (now restricted to this repository's commits).

## Code quality metrics

Whole project, first analysis and after the fixes (`27718f1`):

| Metric | Before | After |
|---|---|---|
| Lines of code | 4,227 | 4,249 |
| Coverage (lines / branches) | 95.6% (96.9 / 92.7) | 95.6% (96.9 / 92.7) |
| Duplications | 0.0% | 0.0% |
| Security / Reliability / Maintainability | **D** / **C** / A | **A** / **A** / A |
| Issues | 29 (23 vulnerabilities, 3 bugs, 3 code smells) | **0** |
| Technical debt | 19 min | 0 |
| Quality gate | Passed | Passed |

The gate passed even before, because it judges **new code** only; the D came from the old
workflows. Every issue was reviewed: 22 fixed, 7 kept as by design, each with an
`@SuppressWarnings` and its reason in the code (CSRF off only on the stateless proxy chain, a
constant SQL suffix, a log line after validation, a per-thread digest kept on purpose,
Post/Redirect/Get, the audit writer's interrupt used as its stop signal).

## Lessons learned

- **One source is not enough.** Dependabot, CodeQL and Snyk see different databases: the
  worst finding (4 Critical) came from the tool added last.
- **A green gate can hide a D.** Measuring new code only is right for daily work, but the
  first analysis must be read in full.
- **Findings need judgement.** About a quarter were false positives; one I first took for a
  real bug (an interrupt in the audit writer) proved by test to be correct. Recording the
  reason next to the code keeps that judgement reviewable.
- **The pipeline is attack surface too**: most of the D was CI configuration, not Java.
- **Fixing exposed other problems**: verifying the driver upgrade revealed a flaky test (a
  race in `AuditServiceTest`), and the Snyk job skipped the image scan whenever the
  dependency scan failed.
