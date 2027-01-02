# Changelog

## Unreleased

### Added

- `sca snyk plan` and `sca snyk run`: the Snyk scan of a central CI job, ported from the notifier. `plan` reads a list of repos (`snyk-repos.json`) and the latest engine report of each (GitHub and GitLab) and writes `plan.json`; `run` scans every planned version with the Snyk CLI as an unprivileged build user in an empty environment (allowlist: `PATH`, `HOME`, `JAVA_HOME`, `SNYK_TOKEN`, `SNYK_DISABLE_ANALYTICS`, `GPR_USERNAME`, `GPR_PASSWORD`), cleans up after each version, re-checks the single-binary tools against the engine's pins before each repo (exit 3 on a mismatch), keeps a version timeout and a run deadline, and writes `run.json`, `report.json` and the Snyk files per repo. See Snyk scan in the README.
- `sca tools install --tools snyk,node,uv,snyk-to-html`: the Snyk CLI v1.1308.4 (pin table entry), Node.js v22.23.5, uv and snyk-to-html 3.7.11 (`npm ci` from a lock file with integrity hashes). They are installed only when named; the default is still trivy, osv-scanner, oras and crane.

### Fixed

- `sca import snyk`: the CVE, GHSA and CWE identifiers of a vulnerability are sorted, so `id`, `names`, `aliases` and `cwe` no longer change with the order Snyk lists them in (two scans of one commit gave reports that differed only in these lists).

## v0.14.1

### Fixed

- Security backport: a transitive package that only a lockfile holds and that the lock of Base already has at the fixed version (a constraint in `[tool.uv]`, an override) is a leftover `pending-release`, no longer `no-direct-path` (G32).
- Security backport: a lane publish that fails before it reads `backport.json` keeps its line in `publish.json` (it was `null`, the summary printed `None deps failed`) (G29).

### Changed

- Pinned actions bumped: `gradle/actions/setup-gradle` v6.5.0 (`sca_backport`), `actions/create-github-app-token` v3.5.0 (`sca_backport_publish`).

## v0.14.0

### Added

- Security backport: the GitLab adapter (`--forge gitlab`, `--repo` = the project id or path, `--gitlab-api`, `--commit-identity`, `--gitlab-bot`, `--gitlab-scan-ref`, `--gitlab-scan-job`; tokens `SCA_GITLAB_READ_TOKEN` for every job and `SCA_GITLAB_WRITE_TOKEN` for `publish`). Reads use REST v4 and git on the clone (`list_tree`, `commit_tree`, `commits_above`, `relation`); the branch is written by a push under a lease (`--force-with-lease`) of commits built by plumbing from the verified trees in a fresh repo, never retried; the merge request is a draft by the `Draft: ` title prefix, which an update never sends again; the CI record is the head pipeline of the merge request. Protected paths are `.gitlab-ci.yml`, `.gitlab/` and the project's `ci_config_path`; the policy file is `.gitlab/sca-backport.toml`. 
- Security backport on GitLab: the launch template `gitlab/sca-backport.gitlab-ci.yml` (a schedule named by the `schedule` input or a manual run with `SCA_BACKPORT_LINE`, on a protected ref; `evaluate`, then a child pipeline with `backport-X.Y`, `publish-X.Y` and `summary`; the write token only in the protected environment `sca-backport-publish`; every job refuses a runner that is not a container) and the commands it runs: `sca gitlab pipeline` (writes the child pipeline from the evaluate matrix) and `sca toolchain install` (node, npm, python, poetry, uv, java and the Gradle JDKs of a line on a stock Linux image, every download checked against a pinned or vendor published sha256). See Security backport on GitLab in the README.

- Security backport on GitLab: central launch. The template inputs `repo` (target project id or path, default `$CI_PROJECT_ID`) and `policy` (TOML text, the base policy; the policy file of the target can only restrict it, default empty); `sca gitlab pipeline` gets `--repo` and `--policy-file`.

### Changed

- Security backport on GitLab: the template input `name` (default `sca-backport`, `^[a-z0-9][a-z0-9-]*$`) names the parent jobs `<name>-evaluate` and `<name>` and every reference to them, so a central project can include the template once per target; the default keeps the current names. `sca gitlab pipeline --evaluate-job` passes the parent evaluate job name to the child jobs (they fetch its artifacts).

- Security backport: with `--policy` (the central launch) the policy file of the repo no longer replaces it but can only restrict it (`enabled = false` disables, `dry_run = true` forces a dry run, other fields ignored); `evaluate` and the publish check 2 share `policy.load`.
- Security backport: the host sits behind a `Forge` port with one GitHub adapter, no change of behaviour. `--forge` and `--repo` are now required options of `evaluate`, `run` and `publish` (the actions pass them).

### Fixed

- Security backport: the job summary column `PR / branch` of a dry run shows the planned actions as `planned: created / created` when the dry run planned writes (it showed `created / created` although nothing was written).
- Security backport: the JSON Schemas moved from `schema/` into the package (`src/sca/schema/`, read with `importlib.resources`), so `sca backport publish` works from a non-editable install (the GitLab template); `publish` with a relative `--artifact-dir` no longer fails the bundle fetch (git runs in the scratch clone).

## v0.13.1

### Fixed

- Security backport: an image PR that would close no id is not opened; the job summary shows all codes (#57).
- Security backport: closed ids are credited by versions per step, and leftovers name their step (#58).
- Security backport: a policy dry run no longer mints a GitHub App token (G25); the image lane reports no fix for an unknown released digest (G18); a test for the Poetry target check (G16) (#59).

## v0.13.0

### Added

- Security backport: `sca backport` (`evaluate`, `run`, `publish`, `summary`) and the actions `sca_backport` (read side) and `sca_backport_publish` (write side, as a GitHub App). Per release line of the policy window (`.github/sca-backport.toml`) it keeps up to two draft pull requests: dependencies (picks of development commits, in-major bumps incl. Gradle shared properties, catalog keys and build-script literals, targeted transitive lock updates for npm, Poetry and uv) and image (base image digest bump). An id counts as closed only when the resolved versions of the line no longer have it; the PR marker lists the closed and expected ids. The repository CI builds and gates the PR; the backport records the CI state and does not react to it. See Security backport in the README.
- Schemas `backport.schema.json`, `backport-publish.schema.json`, `backport-marker.schema.json`.

### Changed

- The `generate_gradle_lockfiles` action runs its steps from `src/sca/gradle/generate_lockfiles.sh` (shared with the backport); same behaviour.

### Removed

- The old fixer: the actions `sca_fix_plan` and `sca_fix_apply`, the `sca.plan` and `sca.fix` packages and the `sca plan` command. The security backport replaces them. Released tags keep them. `sca_rules` stays (the scan and the report use it).

## v0.12.0

### Added

- `sca import snyk --host HOST`: the `host` of the report (default `SCA_RUN_HOST`, else `github.com`).

### Changed

- Network retries are gentle: 3 attempts, pauses of 30 s and 90 s, one line on stderr per retry. `sca tools install` (downloads) and `sca db` (each Trivy database download, which was not retried) use them; `gitlab/sca.gitlab-ci.yml` runs `apt-get` with `Acquire::Retries=3`. The `generate_gradle_lockfiles` action repeats Gradle the same way, only when its log shows a repository outage or rate limit (429, 5xx, timeout); a 429 from Maven Central failed `source-0.51.0-rc.0` of ai-dial-core on 2026-11-28.
- The `generate_gradle_lockfiles` action limits every Gradle attempt to 15 min (`timeout`); a timed out attempt is retried like an outage.

### Fixed

- The summary no longer says "Risk acceptance not applied" for a source target that is `not_applicable`.

## v0.11.0

### Added

- `sca targets --source git --default-branch BRANCH`: the release set from the tags of the local git checkout, on any git host (`--repository` is the project path, nested groups allowed). The newest patch of a line is the highest version, a shallow checkout is refused, `SCA_REGISTRY_USER` and `SCA_REGISTRY_PASSWORD` are used to list the image tags. `--source github` stays the default.
- `gitlab/sca.gitlab-ci.yml`: a GitLab CI include (`spec:inputs`) with the report-only job `sca-scan`, see GitLab in the README.

## v0.9.0

Action inputs and outputs of the existing actions are unchanged, except the new optional inputs of `sca_query_osv`. New actions: `sca_tools`, `sca_db`, `sca_scan`.

### Added

- Run context `SCA_RUN_*` (`SCA_RUN_HOST`, `_REPO`, `_ID`, `_ATTEMPT`, `_URL`, `_EVENT`, `_ACTOR`, `_ENGINE_REF`): the commands of the scan engine (`targets`, `osv`, `merge`, `plan`, `tools`, `db`, `scan`) no longer read `GITHUB_*` variables (`sca.fix.fix_apply` still reads `GITHUB_RUN_ID`, `GITHUB_OUTPUT` and `GITHUB_STEP_SUMMARY`); the composite actions map the GitHub values.
- `outputs.json`, `annotations.json` and `summary.md` in the output directory of a command (also when it fails): the step outputs, the workflow annotations and the job summary are rendered from them by `actions/_github/github_adapter.py`; the commands print no workflow commands.
- `host` in `targets.json` and `report.json`.
- `sca tools install`: installs Trivy v0.76.2, osv-scanner v2.7.1, oras v1.3.4 and crane v0.22.1 (Linux amd64 and arm64) from one pin table (`src/sca/tools/pins.py`); the sha256 is verified on every run, also of a cached download. `DIR/downloads` keeps the verified artifacts, `DIR/bin` is recreated on every run with only the binaries placed from them. Another Trivy version needs `--trivy-sha256`. `sca tools key` prints the cache key of the downloads.
- `actions/sca_tools`: the public action around it (inputs `tools`, `trivy-version`, `trivy-sha256`, `dir`; output `dir`, the absolute `bin` directory); only `bin` is on `PATH` afterwards.
- `sca db` and `actions/sca_db`: download the Trivy vulnerability and Java databases (repositories from the arguments, `TRIVY_DB_REPOSITORY` / `TRIVY_JAVA_DB_REPOSITORY` or the defaults of the engine) and describe the snapshot (`db-info.json`, output `db-info`), in place of the `trivy-db` job steps of `sca_scheduled.yml`. The handoff of the databases to the scan jobs stays with the caller.
- `sca scan` and `actions/sca_scan`: scan one target with Trivy and write its parts (`trivy/<id>.json`, `.status.json`, `.txt`, `.trivyignore`, `.gradle-graph/`), in place of the scan steps of the `trivy` job of `sca_scheduled.yml`. The scan settings are owned by the engine, a failed scan (or any exception, or a bad argument value) leaves a `failed` status and exits 1 (2 for a bad value). Registry credentials are `SCA_REGISTRY_USER` and `SCA_REGISTRY_PASSWORD` (inputs `registry-user`, `registry-password`), given to Trivy through its environment for an image of `--registry` only; the `docker login` of the workflow is not needed.
- `sca osv`: the direct image scan runs without a Docker daemon: `crane pull --platform linux/amd64` writes the image to a temporary tar (one image at a time, deleted after the scan, also after a failure) and `osv-scanner scan image --archive` scans it; `docker image rm` is gone. A failed pull is a failed target (`crane pull failed (exit N): ...`). The option `--registry` and `SCA_REGISTRY_USER` / `SCA_REGISTRY_PASSWORD` work as in `sca scan` (the host rule is shared, `sca.lib.registry`); crane gets them through a `config.json` (mode 0600) in a temporary `DOCKER_CONFIG` for an image of that host only, any other image is pulled anonymously with a `config.json` without credentials (the file always exists, so no Podman auth file of the machine is read; `docker.io` uses the key `https://index.docker.io/v1/`). No command of `sca osv` or `sca scan` gets `SCA_REGISTRY_*`, `DOCKER_CONFIG` or `REGISTRY_AUTH_FILE` from the machine; a half-set or comma credential pair is refused before the first target. osv-scanner extracts the archive into the temporary directory of the image (`TMPDIR`), the actions set `TMPDIR` under `runner.temp`, and `sca` turns SIGTERM into an exit so the cleanup runs. The pull has its own timeout (600 s).
- `actions/sca_query_osv`: installs crane too; new optional inputs `registry`, `registry-user`, `registry-password` (no `docker login` needed).
- GitHub Release for every tag `v*` (`.github/workflows/release.yml`): sdist, wheel and `SHA256SUMS`; the tag must match the package version; `-rc`, `-a` and `-b` tags are pre-releases.

### Changed

- **Behaviour change:** the fixer rescan (`sca_fix_apply`) runs Trivy like `sca scan` (the settings of `sca.trivy`, nothing inherited from the machine, an empty config file: the `trivy.yaml` of the repository is not read; timeout 15m). It uses the databases already in the cache, like `sca scan` (no update; the caller downloads them first, so the baseline and all rescans of a line see one database state); `TRIVY_CACHE_DIR` is the only variable taken from the environment.
- **Behaviour change:** `sca scan` and `sca db` run Trivy with nothing inherited from the machine (no `TRIVY_*`, an empty Docker config) and with an empty config file: the `trivy.yaml` of a scanned repository is not used by the scheduled scan (its settings could filter findings), and the Trivy timeout is engine-owned (15m, `TRIVY_TIMEOUT` in the scan settings). The `trivy-version` input of `sca_query_osv` is optional (empty: the pinned version).
- One Python package, `ai-dial-sec-sca` (src layout), with the command `sca` (`targets`, `osv`, `merge`, `plan`); the actions run `python -P -m sca <command>` so the checked-out workspace cannot shadow the engine.
- `sca targets` exits 2 on a usage error.
- `sca_query_osv` and `sca_resolve_targets` install their tools with `sca tools install`; osv-scanner is pinned in the table instead of the action, and oras comes from the table (v1.3.4) instead of `oras-project/setup-oras`. Only the verified downloads are cached by `actions/cache` (the binaries are rebuilt on every run) under a key from `sca tools key` (platform, tools, pinned versions and checksums). The inputs `trivy-version` and `trivy-sha256` keep their meaning.
- `sca <command> --help` shows `usage: sca <command> ...` (it showed `__main__.py`).
- **BREAKING for direct consumers:** the Gradle init script moved from `actions/generate_gradle_lockfiles/lockfiles.init.gradle` to `src/sca/gradle/lockfiles.init.gradle` and is shipped as package data (a pip install can generate Gradle lockfiles); the old path is gone. The `generate_gradle_lockfiles` action reads it from the new place. The lockfile command of `sca_fix_apply` gets its path in the environment variable `SCA_GRADLE_INIT_SCRIPT`.
- **BREAKING for direct consumers:** the internal action `actions/_install_trivy` is removed; use `actions/sca_tools`.
- **BREAKING for direct consumers:** the packages `sca-rules` and `sca-fix-plan` in subdirectories are gone; import `sca.rules` and `sca.plan` from `ai-dial-sec-sca`. The scripts are no longer runnable by path; use `python -m sca <command>`.
- The fixer publishes no free text from Dependabot: `dependabot_detail` carries only whitelisted package fields of `error-details`, the error type is checked against a list (else `unknown`), the CLI stderr and stdout go to the job log; `redact()` is removed.
- The fixer hold (`fix_would_drop`) also covers a raw `security_update_*` `dependabot_result` of the npm-override path; a fix branch whose commit has no parent is rebuilt.
- Trivy fixed versions: only a bare `<V` or `<=V` alternative is dropped; `<2.0 >=1.5`, `~=1.4.2` and `==1.2` stay as written.
- The release workflow marks a tag below the highest stable version `--latest=false`.

## v0.8.1

`report.json` stays at `schema_version` 4; the two new fields are additive and appended at the end of a record. Without them the report is the v0.8.0 report byte for byte.

### Added

- `versions[].vulns[].upgrades`: per installed version of a record, the target version by the rule of the fix plan, or the `reason` there is none (`needs_major`, `no_fixed_version`, `version_unparsable`, `image_rebuild`).
- `versions[].vulns[].dev_state`: `fixed`, `removed`, `open` or `incomplete`, the state `sca_fix_plan.classify` gives; `null` on development records and without a development version.
- `actions/sca_rules`: an installable package with the rules the engine and the fixer share (package key, version order, upgrade target, fixed-in-development state). `sca_fix_plan` needs it installed next to it and fails at import with a message when it is missing; the actions put it on `PYTHONPATH`.
- `sca_fix_apply`: nothing is pushed when the release branch moved since the checkout (`pr.reason_code` `base_moved`, no pull request is created or edited; the next run starts from the new tip), and the push of `sca-fix/<branch>` uses `--force-with-lease` on the fetched tip, so a concurrent push is never overwritten.
- `result.json` of `sca_fix_apply`: `pr.number`, `pr.base` and `pr.url` (null without a pull request, always present); the file is documented as the contract for consumers (README).

### Changed

- Calendar versions (the first component has four digits or more, for example `2024.8.30`) have no major: a newer year is a normal upgrade, not `needs_major`. Two-digit years (`24.1`) keep the semver major.
- `upgrades`: with development evidence (development fixes every record of the package that contains the installed version) every record of the package gets the group's target; without it a record with no fixed version above the installed version has `no_fixed_version`. It is the package-wide fact over all records with `allow-major` none; the plan can differ. Computed once per package and installed version (a package with 1000 records takes well under a second).

- The target rule: a target taken from the fixed versions must not be vulnerable to any other record of the package (it is at or above the highest fixed version of each record, at or above a fixed version of its own major.minor, or at or above the highest fixed version of its own major, so a record with one fix per major does not block a valid target of the major); a development version is the target as before; versions that compare equal (`1.2`, `1.2.0`) are chosen by the spelling with as many components as the installed version, then by text, the same on every run. The plan can differ from v0.8.0 for a package whose records are fixed on different branches.
- The development data of a record must be complete in each kind of target the record was found in: a library found only in an image is judged by the development image of the same image, not by the source scan; a library with a source target needs the development sources only, as before. A library found only in an image is now `development_data_incomplete` when the development image scan failed.
- The package key, the version order, the target rule and the development state live once in `sca_rules`; `sca_fix_plan.versions` is gone (its names are in `sca_rules`).

## v0.8.0

`report.json` stays at `schema_version` 4. Every change to it is additive (new optional fields); no field is renamed, retyped or removed. Without the new inputs the report differs from v0.7.0 only by the new fields and by one intended change: the `.trivyignore` rule of a scan-tag run (see Changed).

### Added

- `sca_merge_results`: optional input `engine-ref` (also the environment variable `SCA_ENGINE_REF` and the argument `--engine-ref`) sets the `engine` of the report. Order: argument, environment variable, the ref the action runs from, else `null`.
- `sca_query_osv`: optional input `offline-db-dir`. Given, osv-scanner runs both scans with `--offline` against the databases the caller downloaded (the engine never downloads them). A `no offline version of the OSV database` message on stderr fails the target whatever the exit code. A target may carry `image_scan_disabled_reason`, shown as the reason of the skipped OSV image scan.
- Acceptance rules of the caller: the optional `acceptances` list of `targets.json` marks the matching findings (`accepted`: `{until, reason, rule}`) and records (`accepted`: `{until}`), and `report.json` gets `acceptances[]` with `expired`, `bad_expiry` and `matched` per rule.
- `version_kinds` of `targets.json`: the kind of a version from the caller (`development`, `release`, `candidate`) for refs that are not semver tags. For a mapped version `latest` follows `kind == "release"`.
- `versions[].role` (`dev`, `rc`, `rel`, `rel-1` or `null`).
- `pkg_key` on `versions[].vulns[]` and `versions[].packages[]`: the normalized package name the engine groups by.
- `src_pkg` on `versions[].vulns[]` and `versions[].packages[]`: the Trivy source package of an OS package.
- `title` on `versions[].vulns[]`: the Trivy title, else the OSV summary.
- `summary` and `src_pkg` on `findings[]`: the OSV summary (`null` for Trivy) and the Trivy `SrcName` (`null` otherwise).
- The fixer: the actions `sca_fix_plan` (fix plan, schema 2) and `sca_fix_apply` (Dependabot CLI, npm override, opt-in base image bump, proof by rescan, one pull request per release line), and `records_of` in `sca_merge_results` so the applier builds records the way the report does.
- `sca_query_osv` and `_install_trivy`: optional input `trivy-sha256`, the sha256 of the Trivy release archive of the runner's architecture, for a `trivy-version` that has no pinned value in the engine (pinned: `v0.76.2`, Linux-64bit and Linux-ARM64). `trivy-version` must have the form `vX.Y.Z`; anything else fails with an error.
- `acceptances[].bad_rule`: a rule of the wrong shape (see the README) is kept with `bad_rule: true`, never acts and does not stop the report; the summary lists such rules.
- `sca_fix_plan.upgrade_target(installed, records, dev_versions=(), allow_major="none")`: the public form of the plan's target rule, returning `(target, evidence, reason_code)`.

### Changed

- The `.trivyignore` of the only source target is read when the run has no default-branch source (a run whose source is a version). When a line and an acceptance rule name the same vulnerability, the earliest `until` wins.
- Intended change, without a new input: in a scan-tag run (the only source target is a tag, not the default branch) the `.trivyignore` of that tag is read and marks the records, as described in the previous item; the golden report `report_scan_tag.json` records it. Consumers of `ignores` and `ignores_error` see the tag's file there.
- `ignores_error` is `null` for a run without any source target (images only); it was an error text.
- `summary.md`: a row lists at most 5 vulnerability ids and then `+N more`, and a commit shared by several source targets is listed once under `Seen in`. `report.json` is not affected.
- Trivy is installed from the aquasecurity/trivy GitHub release of `trivy-version` (sha256 of the archive pinned per version in the engine, else `trivy-sha256`; cached by version, OS and architecture; the cached archive is verified again on every run) instead of `aquasecurity/setup-trivy`, which downloaded from `get.trivy.dev`.
- ORAS CLI 1.3.4 (was 1.3.3) and `oras-project/setup-oras` v2.0.3 in `sca_resolve_targets`.

### Fixed

- A Trivy title that is JSON `null` no longer crashes the merge.
- Two refs of one version mapped to different kinds in `version_kinds` is an input error (`ValueError` naming both refs) instead of the first one winning.
- A malformed acceptance rule (a string `targets`, string `ids`, missing `package`) no longer crashes the merge or matches by substring.
- A Trivy install no longer fails on a cache miss when `get.trivy.dev` does not resolve.
