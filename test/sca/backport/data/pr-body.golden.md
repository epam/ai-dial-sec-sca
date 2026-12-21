## Summary

- Lane: deps
- Triggers: fixable, dev-commit
- Priority: critical
- Findings: artifact:7
- Other PR: [#8](https://github.com/example/repo/pull/8)

## Security fixes

| package or commit | change | ids closed | source |
|---|---|---|---|
| `chore: bump deps \| with a pipe` | part | `CVE-2020-1` | [aaaaaaaaaaaa](https://github.com/example/repo/commit/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa) |
| `lodash` | `4.17.15 -> 4.17.21` | `GHSA-x` | bump |

Applied picks that close no listed id: 1.

## Leftovers

| id | package | reason | note | where |
|---|---|---|---|---|
| `CVE-2020-3` | `minimist` | major-only |  |  |
| `CVE-2020-4` | `other` | hold: min-age | `until 2026-12-20` |  |

## Verification

- Closure by resolved versions: 2 of 3 fixable ids closed, 1 unpredicted
- Gradle resolution: 1 runs, failed: unpredicted: rate-limit (`HTTP status code 429`); 1 trees scanned without the generated lockfiles
- Trivy cross-check (trivy v0.76.2) disagrees: GHSA-x (trivy-open)
- PR CI at this run: red, Base: green, failed: `build (step: Test)`, `lint`

## How to rerun

Dispatch the `SCA backport` workflow with `lines` = `1.2` and `force`. The label `sca-backport:hold` snoozes this PR's lane.

<!-- sca-backport: {"base_sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","codes":["picked: prerequisite","picked: part"],"findings_source":"artifact:7","fixable_ids":["CVE-2020-1","CVE-2020-2","GHSA-x"],"hash":"1111111111111111111111111111111111111111111111111111111111111111","held":[{"sha":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","until":"2026-12-20"}],"ids":["CVE-2020-1","GHSA-x"],"lane":"deps","leftovers":[{"id":"CVE-2020-3","reason":"major-only"},{"id":"CVE-2020-4","reason":"hold: min-age"}],"leftovers_more":0,"v":4} -->
