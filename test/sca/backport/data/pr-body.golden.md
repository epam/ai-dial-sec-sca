## Summary

- Tier: 0 (full)
- Triggers: fixable, dev-commit
- Priority: critical
- Findings: artifact:7
- Codes: demoted: T2

## Security fixes

### Dependencies

| package or commit | change | ids closed | source |
|---|---|---|---|
| `chore: bump deps \| with a pipe` | part | `CVE-2020-1` | [aaaaaaaaaaaa](https://github.com/example/repo/commit/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa) |
| `lodash` | `4.17.15 -> 4.17.21` | `GHSA-x` | bump |

Applied picks that close no listed id: 1.

### Image (expected ids, the daily report verifies)

| image | digest | ids expected | lane |
|---|---|---|---|
| `Dockerfile` | `@sha256:333333333333` | `CVE-2020-2` | image |

## Leftovers

| id | package | reason | note |
|---|---|---|---|
| `CVE-2020-3` | `minimist` | major-only |  |
| `CVE-2020-4` | `other` | hold: min-age | `until 2026-12-20` |

## Verification

- Closure by resolved versions: 2 of 3 fixable ids closed, 1 unpredicted
- Gradle resolution: 1 runs, failed: unpredicted: rate-limit (`HTTP status code 429`); 1 trees scanned without the generated lockfiles
- Trivy cross-check (trivy v0.76.2) disagrees: GHSA-x (trivy-open)
- PR CI: green

## How to rerun

Dispatch the `SCA backport` workflow with `lines` = `1.2` and `force`. The label `sca-backport:hold` snoozes the line.

<!-- sca-backport: {"base_sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","codes":["demoted: T2","picked: part"],"findings_source":"artifact:7","fixable_ids":["CVE-2020-1","CVE-2020-2","GHSA-x"],"hash":"1111111111111111111111111111111111111111111111111111111111111111","held":[{"sha":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","until":"2026-12-20"}],"leftovers":[{"id":"CVE-2020-3","reason":"major-only"},{"id":"CVE-2020-4","reason":"hold: min-age"}],"leftovers_more":0,"level":0,"tier_key":"2222222222222222222222222222222222222222222222222222222222222222","v":2} -->
