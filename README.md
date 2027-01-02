# ai-dial-sec-sca

Composite GitHub Actions that run the software composition analysis (SCA) scan of AI DIAL repositories: [Trivy](https://trivy.dev/) finds known vulnerabilities in every target, [OSV](https://osv.dev/) then checks the language packages Trivy found plus, for image targets, the image itself (its OS packages included), and the results are merged into one report.

These actions are called by the `sca_scheduled.yml` workflow of [epam/ai-dial-ci](https://github.com/epam/ai-dial-ci). They are not meant to be used directly: repositories call that workflow, which orchestrates the scan and the actions below.

## Actions

- `actions/sca_resolve_targets`: builds the list of scan targets and resolves the releases: the default branch source, the source of each release of the release set, and, per image, `development` and the same release tags. The release set is the newest patch of each of the last `release-lines` (default 2) minor lines (`X.Y.Z` tags of non-prerelease, non-draft GitHub releases), plus at most one candidate. The candidate is the newest prerelease (by version, `X.Y.Z-pre`) whose base version is greater than the newest stable; a prerelease of an already published version is not scanned. A stable release whose tag is not `X.Y.Z` is left out of the set and counted in one notice. The release listing is read page by page (up to 1000 releases). Inputs: `scan-tag` focuses the run on one git tag (its source and the tag in every image, no `development`); `osv-image-scan` is the repository's own setting that switches the direct OSV image scan off; `force-image-scan` runs that scan anyway (a manual run) and marks the run with `forced_image_scan` in `targets.json` and `report.json`. Pass `osv-image-scan` as the repository sets it, not combined with the force flag: the action does the combining.
- `actions/sca_db`: downloads the Trivy vulnerability and Java databases into `cache-dir` (`sca db`, see Trivy below) with Trivy installed by `sca tools install`. Inputs: `cache-dir` (default `$RUNNER_TEMP/trivy-cache`), `trivy-db-repository` and `trivy-java-db-repository` (comma separated, tried in order; empty means the engine default), `trivy-version`, `trivy-sha256` (as in `sca_tools`). Output: `db-info`, JSON `{vulnerability_db_updated_at, java_db_updated_at}`, also in the job summary. The caller hands `cache-dir` over to the scan jobs (a workflow artifact), the action does not. It saves the cache of the Trivy download.
- `actions/sca_scan`: scans one Trivy target of `targets.json` against `cache-dir` (`sca scan`, see Trivy below) and writes its parts into `parts-dir`. Inputs: `targets-file`, `target-id`, `kind` (`fs` or `image`), `parts-dir` (required), `tree` (the checkout of a source target; empty for an image or a failed checkout), `cache-dir`, `registry`, `registry-user`, `registry-password` (credentials, used for an image of `registry` only, any other registry is anonymous), `lockfiles` (the number of generated Gradle lockfiles, for the status), `graph-dir` (the Gradle dependency graph, copied into the parts), `failed` (the reason a step before broke: the target is failed with it and Trivy does not run; the action runs after such a failure with `if: always()`, and a Trivy install that broke or was skipped is the reason `trivy setup failure`), `trivy-version`, `trivy-sha256`. Output: `status` (`ok` or `failed`). A failed target fails the action, its status part is written either way. It restores the tools cache that `sca_db` saved.
- `actions/sca_query_osv`: checks the language packages found by Trivy against OSV with osv-scanner; an image target also gets a direct image scan without a Docker daemon (`crane pull --platform linux/amd64` into a temporary tar, `osv-scanner scan image --archive`, the tar deleted afterwards, one image at a time), which reads the image's own package database and so checks its OS packages against OSV correctly (a BOM cannot: OSV keys its records by the source package name). The BOM query runs either way, so a package either detector sees keeps its OSV check. The action installs Trivy, osv-scanner and crane with `sca tools install` (see `sca_tools`): `trivy-version` is a tag of the form `vX.Y.Z`, else the action fails; a version that is not in the pin table needs the optional input `trivy-sha256` (the sha256 of the release archive of the runner's architecture), else the action fails. Optional input `offline-db-dir`: a directory with the osv-scanner offline databases that the caller downloaded beforehand (the engine never downloads them; the crane pull still needs the registry). Given, the action sets `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` to it and runs both scans (BOM and image) with `--offline`, which also switches off the other network features of osv-scanner. An osv-scanner run that reports `no offline version of the OSV database` on stderr fails its target whatever the exit code, with the stderr tail as the reason. Empty (the default): nothing changes. A target of `targets.json` may carry `image_scan_disabled_reason` next to `image_scan_disabled`; it is then the reason shown for the skipped image scan.
- `actions/sca_merge_results`: normalizes the Trivy and OSV reports, merges them into `report.json` and writes the `summary.md` job summary (see below). Optional input `engine-ref` sets the `engine` field of the report; empty (the default) means the ref the action runs from, read from the runner path of the action (`github.action_ref` is not reliable in composite actions), which is `null` for an action used by a local path. The scripts take it from `SCA_RUN_ENGINE_REF`, or the `--engine-ref` argument of `merge_results.py`, which wins; they do not look at the path they run from.
- `actions/sca_tools`: installs Trivy, osv-scanner, oras and crane into a directory and puts it on `PATH` (`sca tools install`, see Tools below). Inputs: `tools` (comma separated, default all four), `trivy-version` (default: the pinned one), `trivy-sha256` (for a Trivy version that is not pinned), `dir` (default `$RUNNER_TEMP/sca-tools`, resolved to an absolute path). Output: `dir`, the absolute path of the `bin` directory that is on `PATH`. `sca_query_osv` and `sca_resolve_targets` run the same command in a step of their own, because a composite action cannot use a sibling action by a relative path.
- `actions/generate_gradle_lockfiles`: generates Gradle lockfiles on the fly so Trivy can resolve Gradle dependencies (repository files are not modified).
- `src/sca/rules`: the rules of the engine, merge and report (package key, version order, upgrade target, fixed-in-development state of a record), see Shared rules below.

The code is one Python distribution, `ai-dial-sec-sca` (`pyproject.toml`, import package `src/sca`, no runtime dependencies, Python 3.12): `sca.lib` (run context, output files), `sca.targets`, `sca.osv`, `sca.merge`, `sca.rules`, `sca.imports`. `pip install .` gives the `sca` command with the subcommands `targets`, `osv`, `merge` and `import`; the composite actions do not install it, they run `python -P -m sca <command>` (`-P` keeps the checked-out workspace off the import path) with `PYTHONPATH` set to `src`, so the layout of the repository must stay as it is. The GitHub side is a standard-library script run by path, `actions/_github/github_adapter.py`; it is not part of the package, which prints no platform syntax.

## Inputs

The inputs of every action are in its `action.yml`; these are the ones a caller sets.

`sca_resolve_targets`:

| Input | Default | What it does |
|---|---|---|
| `repository` | none (required) | The repository (owner/name) whose code is scanned and whose releases are resolved. |
| `registry` | `ghcr.io` | The container registry the images are pulled from. |
| `images` | empty | Image names without registry, one per line; empty means a source scan only. |
| `release-lines` | `2` | How many of the newest minor release lines are scanned, plus the newest candidate. |
| `scan-tag` | empty | Focus the run on one git tag instead of the release set. |
| `osv-image-scan` | `true` | The repository's own switch of the direct OSV image scan. |
| `force-image-scan` | `false` | Run the OSV image scan although the repository switched it off (a manual run). |

`sca_query_osv`:

| Input | Default | What it does |
|---|---|---|
| `targets-file`, `parts-dir`, `output-dir` | none (required) | The `targets.json` of the resolver, the Trivy parts, the folder of the OSV parts. |
| `trivy-version` | empty | The Trivy release tag (for example `v0.76.2`) installed from the GitHub release; empty means the pinned one. |
| `offline-db-dir` | empty | The osv-scanner offline databases, downloaded by the caller; given, both scans run with `--offline`. |
| `registry`, `registry-user`, `registry-password` | empty | The registry host the credentials are for, and the credentials (`SCA_REGISTRY_USER`, `SCA_REGISTRY_PASSWORD` of the command step only). crane gets them, through a temporary `DOCKER_CONFIG` with one `auths` entry, only for an image of `registry`; any other image is pulled anonymously. No `docker login` is needed. |

`sca_merge_results`:

| Input | Default | What it does |
|---|---|---|
| `targets-file`, `parts-dir`, `output-dir` | none (required) | The `targets.json`, the scan parts of both scanners, the folder of `report.json` and `summary.md`. |
| `trivy-db-info` | empty | The Trivy DB snapshot of the run as JSON; empty means unknown. |
| `engine-ref` | empty | The ref stated as `engine` in the report; empty means the ref the action runs from. |

Optional keys of `targets.json` that the caller may add before the merge (the resolver does not write them):

| Key | Type | What it does |
|---|---|---|
| `acceptances` | list of rules | Risk acceptance rules of the caller (see Acceptance rules). |
| `version_kinds` | object, ref to kind | The kind of a version whose ref is not a semver tag (see `versions[]`). |
| `image_scan_disabled_reason` | string, on a target | The reason shown for a skipped OSV image scan (next to `image_scan_disabled`). |


## Security backport

`sca backport` (`evaluate`, `run`, `publish`, `summary`) keeps up to two draft pull requests per release line, one per lane: dependencies (branch `sca-backport/deps/release-X.Y`) and image (`sca-backport/image/release-X.Y`). Each has its own marker, triggers and recorded CI state (the backport never reacts to CI: a lane is rebuilt on its triggers only), and names the other in its body (`- Other PR:`). It runs from two composite actions, called by a reusable workflow of the repository that is backported:

- `actions/sca_backport`: the read side. Input `command` is `evaluate` (output `matrix`, a JSON list of `{line, toolchain}`, and `codes`, line to lane to code), `run` (builds one `line`, installs Trivy, crane and the `toolchain` of the line first; outputs `go` and `status`; the artifact is `output-dir` with a directory `deps/` and `image/`, each with `backport.json`, `pr-body.md` and `stack.bundle`) or `summary` (input `paths`; the table goes to the job summary, the column `PR / branch` reads `planned: ...` in a dry run, the action fails when a line is `failed`). Other inputs: `lines`, `force`, `dry-run`, `dev-branch`, `scan-workflow`, `scan-artifact`, `scan-max-age-hours`, `min-release-age-days`, `trivy-version`, `trivy-sha256`, `app-slug`, `token` (default `github.token`). It holds no write credential.
- `actions/sca_backport_publish`: the write side. Verifies the `artifact-dir` of `run` for `line` and writes, lane by lane (deps, then image), the branch and the draft pull request as the GitHub App `app-slug` (its user id is read from GitHub). Inputs: `app-client-id`, `app-private-key`, `dev-branch`, `dry-run`, `min-release-age-days`, `output-dir`, `token`. Outputs: `status` (`ok`, `dry-run`, `refused`, `failed`) and `pr-urls` (comma separated). It installs no tool and runs no code of the repository.

Token rule: the App key and the installation token exist in `sca_backport_publish` only, in a job of their own that runs on a fresh runner. The token is minted for the current repository with `contents` and `pull-requests` write, is passed to the publish step only (`SCA_APP_TOKEN`) and is never an output; with `dry-run: true` none is minted. Every other job and action uses `github.token` with read permissions. The caller job of `sca_backport` must grant `permissions: contents: read, packages: read, actions: read` (`actions: read`: the scan artifact and the first failed step of a failed CI job in the CI record); `GPR_PASSWORD` defaults to that job token (and `GPR_USERNAME` to the workflow actor). `GPR_*` credentials go to the `run` step only, `BASE_REGISTRY_*` to `evaluate` and `run`. `test/sca/backport/test_actions.py` checks these rules.

## Run context and outputs

The scripts of the engine read no `GITHUB_*` variable and print no workflow command. The composite actions map the GitHub values to the run context the scripts read:

| Variable | Required | GitHub value |
|---|---|---|
| `SCA_RUN_HOST` | yes | host of `github.server_url` |
| `SCA_RUN_REPO` | yes | `github.repository` |
| `SCA_RUN_ID` | yes | `github.run_id` |
| `SCA_RUN_ATTEMPT` | no (1) | `github.run_attempt` |
| `SCA_RUN_URL` | yes | `<server_url>/<repository>/actions/runs/<run_id>`; the run URL is never built by the scripts |
| `SCA_RUN_EVENT` | yes | `github.event_name`, copied to `event` as it is |
| `SCA_RUN_ACTOR` | yes | `github.triggering_actor` |
| `SCA_RUN_ENGINE_REF` | no | the `engine-ref` input if set, else the ref in the runner path of the action |

`sca_resolve_targets` and `sca_merge_results` need the required variables (exit code 2 and a message naming the missing ones otherwise); the host is written as `host` next to `repository` into `targets.json` and `report.json` (a `host` already in `targets.json` wins). `sca_resolve_targets` reads the GitHub token from `GH_TOKEN` and takes the inputs as arguments (`--repository`, `--registry`, `--images`, `--osv-image-scan`, `--force-image-scan`, `--release-lines`, `--scan-tag`, `--output-dir`).

A script writes the following into its output directory, also when it fails:

| File | Content |
|---|---|
| `outputs.json` | `contract` (1), `command`, `status` (`ok`, `failed_targets`, `error`), `engine`, `message` (the error text) and `outputs`, the values that are the outputs of the action: `matrix`, `targets-file` (`sca_resolve_targets`), `failed-count`, `report-file` (`sca_merge_results`). `sca_merge_results` exits 0 with failed targets and says `failed_targets`. |
| `annotations.json` | The messages for the CI UI: a list of `level` (`notice`, `warning`, `error`), `message`, `title` and `target`. |
| `summary.md` | The job summary of `sca_merge_results`. |

The last step of each action (`actions/_github/github_adapter.py render`) turns these files into GitHub: the step outputs (`GITHUB_OUTPUT`), the job summary (`GITHUB_STEP_SUMMARY`, cut to its 1 MiB limit) and one workflow command per annotation. It is the only code that knows these syntaxes, and it does not change the exit status of the action.

The files are described by the JSON Schemas in `src/sca/schema/` (`targets`, `report`, `outputs`, `annotations`); the tests validate what the engine writes against them.

## Job summary

`summary.md` is organized by version (a branch or a release tag), because a reader needs to know what to bump where. Only two tables and the version headings are visible; everything else is collapsed. The numbers come from `versions[]` of `report.json`, so the summary and the report agree.

- `Vulnerabilities`: one row per scanned version (`development` first, then releases from the newest) with the vulnerabilities by severity (`versions[].counts`) and how many have a fix (`Fixable`). A version whose scan failed shows what its `ok` targets found and is marked `(partial)`, as is `All (unique)` when any version failed. The last row, `All (unique)`, counts a vulnerability once however many versions have it, at its worst severity.
- `Packages to update`: the same rows with the vulnerable libraries by their worst severity, the vulnerable OS packages and how many packages have a fix. A package in several versions counts once in the last row.
- A section per version with its libraries and base image OS packages, each in a collapsed table. A package seen in the source and in the images of one version is one row, with `Seen in` naming where (`src` or the image name, each listed once). A row lists at most 5 vulnerability ids, then `+N more`; the whole list is in `report.json`. Rows with a fix come first, development-only packages (marked `dev`) after the others, packages with no fix last, then by severity.
- `Ignore file`: the audit of the `.trivyignore` lines (expired, without expiry, with a bad date, matching nothing). When the file was not read, a line under the header says why (`Risk acceptance not applied: ...`); a run focused on one tag, or without a scanned source target, says nothing.
- `Scan details by target`: the status of every scan, including the failed and not applicable ones.
- Health warnings under the header: the Trivy DB is older than 48 hours at the time of the report, or an `ok` Trivy target scanned no packages.

Marks after a vulnerability id, in brackets:

- `new in DB`: the vulnerability was published at most 14 days before the run.
- `accepted until D`: a `.trivyignore` line or an acceptance rule of the caller accepts it until `D` (see Risk acceptance).
- `fixed in X`: on a release or a release candidate older than the newest release `X`: none of the names of the vulnerability is found in `X` (same class; the package name does not count, so a renamed package is not a fix). Shown only when both versions have the same targets, all their Trivy scans are `ok` and none scanned 0 packages.

A package is not fixable when none of its vulnerabilities has a fixed version. If only some have one, it counts as fixable and `Fixed` lists the versions that exist.

## Shared rules

`sca.rules` (`src/sca/rules`, standard library only) holds the one implementation of: `norm` (the package key), `version_key`, `compare`, `major` and the rest of the version order, `choose_target` and `upgrade_target` (the target rule above), and `Development` (the state of a record against the development version: `fixed`, `removed`, `open` or `incomplete`). The engine imports it.

## GitLab

`gitlab/sca.gitlab-ci.yml` runs the scan of a GitLab project (any git host) in one report-only job, `sca-scan`: it resolves the targets from the local checkout (`sca targets --source git --default-branch BRANCH`: the default branch and the newest patch of the last `release_lines` minor lines from the git tags, an `X.Y.Z-pre` tag is the candidate), scans each source and image target with Trivy, queries OSV and merges the report. Include it pinned to a full commit SHA or a tag, never a branch, with the hash of the file:

```yml
include:
  - remote: https://raw.githubusercontent.com/epam/ai-dial-sec-sca/<40-char-commit-sha-or-tag>/gitlab/sca.gitlab-ci.yml
    integrity: sha256-<base64>   # curl -s URL | openssl dgst -sha256 -binary | openssl base64 -A
    inputs:
      images: my-app/images/my-app
      registry: artifactory.epam.com:6211
```

Other inputs: `registry_user` and `registry_password` (default the CI variables `ARTIFACTORY_USER` and `ARTIFACTORY_PASS`; use a read-only credential; none is anonymous), `release_lines`, `engine` (pip requirement line, hash-checked with `--hash=`), `engine_ref`, `runner_tags`, `stage`. The job needs a Docker executor runner that reaches the registry (no Docker daemon is needed) and a full clone (`GIT_DEPTH: 0`; a shallow checkout fails the run). It runs on schedule, web, api and default-branch pushes (manually on merge requests). The artifacts `report.json`, `summary.md` and `sca-out/` of the job are what the notifier reads. Credential variables: masked and Raw (not expanded, so a `$` in the password survives); a protected variable is empty on unprotected branches and merge requests, and the job then reads the registry anonymously. Java sources are scanned without a JDK or build tool (no `sca java` step), so Gradle and Maven projects get less coverage than in the GitHub flow.

## Security backport on GitLab

`gitlab/sca-backport.gitlab-ci.yml` runs the security backport of a GitLab project (adapter `--forge gitlab`; policy file `.gitlab/sca-backport.toml`, same fields as on GitHub). Include it next to the scan template. It runs on a pipeline schedule whose description is the input `schedule` (default `sca-backport`) and, by hand (web or API), when the variable `SCA_BACKPORT_LINE` is set; always on a protected ref only:

```yml
include:
  - remote: https://raw.githubusercontent.com/epam/ai-dial-sec-sca/<40-char-commit-sha-or-tag>/gitlab/sca-backport.gitlab-ci.yml
    inputs:
      commit_identity: "DIAL SCA Backport <sca-backport@example.com>"
      gitlab_bot: project_123_bot_abc
```

Inputs: `commit_identity` and `gitlab_bot` (required: the author and committer of the backport's commits, one stable identity per GitLab installation, and the username of the write token's bot), `schedule`, `dev_branch`, `scan_ref` and `scan_job` (where the daily scan's `report.json` is read), `min_release_age_days`, `engine`, `engine_ref`, `runner_tags` (an array, for the jobs of the file) and `child_tags` (the same tags as a comma separated string for the child pipeline: GitLab documents an array input in a string only as "its string representation", so the child gets a string input; keep the two equal), `image` (pinned by digest; Debian with Python 3.12, the toolchain of a line is installed by `sca toolchain install`), `stage`. Input values go into the scripts shell escaped (`posix_escape`). `dry_run` is the policy's field; the template has no flag for it. The variable `SCA_BACKPORT_LINE` (X.Y or a comma list) narrows a manual run to those lines and acts at once (a web or API run without it does nothing; it is what the "How to rerun" text of a merge request names).

Central launch: a project of the security team can include the template once per target with `repo` (the target project id or path, default `$CI_PROJECT_ID`) and `policy` (TOML text; empty = the policy file of the target). An explicit `policy` is the base; the target needs no file, and a `.gitlab/sca-backport.toml` there can only restrict it: its `enabled = false` disables, its `dry_run = true` forces a dry run, its other fields are ignored (an invalid file fails the run as ever). The tokens are then variables of the central project (the read token must reach the target, the write token its environment there), and the lock is `sca-backport-<repo>`. Include it once per target with a distinct `name` (default `sca-backport`; the parent jobs are `<name>-evaluate` and `<name>`, and the trigger refers to them): GitLab merges same named jobs, so a second include without its own `name` overwrites the first. The schedule rule is per include: includes with the same `schedule` input all run on that schedule, distinct `schedule` inputs give one schedule per target.

```yaml
include:
  - local: gitlab/sca-backport.gitlab-ci.yml   # or the project/ref form
    inputs: {name: sca-backport-a, repo: group/app-a, commit_identity: "Bot <bot@example.com>", gitlab_bot: backport-bot}
  - local: gitlab/sca-backport.gitlab-ci.yml
    inputs: {name: sca-backport-b, repo: group/app-b, commit_identity: "Bot <bot@example.com>", gitlab_bot: backport-bot}
``` Use one launch mode per target (central or per-project, never both) and one form of `repo` (id or path, never both): GitLab resource groups are per project and per key, so two launches of different kinds or forms never share a lock (the publish lease limits the damage). A spec input string is limited to 1 KB by GitLab; the policy is written into the child scripts as a shell quoted literal.

Jobs (named by the `name` input, default `sca-backport`): `sca-backport-evaluate` (read token) decides the lines and their toolchains and writes the child pipeline (`sca gitlab pipeline`); `sca-backport` triggers it (`strategy: depend`) and holds `resource_group: sca-backport-<project id>`. The child pipeline has per line `backport-X.Y` (30 min; the repo's build code runs here with the read token; the toolchain of the line comes from `sca toolchain install`; the result is a job artifact) and `publish-X.Y` (`needs` its backport, the only job with `environment: sca-backport-publish`, runs no repo code, installs no toolchain), then `summary`. `publish-X.Y` first reads `backport-out/X.Y/outputs.json` and ends successfully unless `go` is `true` (no writes planned). A failing line never stops the others. No job checks the repo out (`GIT_STRATEGY: none`). `summary` is in the job log and in the job artifacts (`summary-out/`); `expose_as` links it only in merge request pipelines.

Executor: every job needs an ephemeral container (Docker or Kubernetes runner, chosen by `runner_tags`). A shell executor ignores `image:` and would run repo code on the runner host; GitLab gives the job no way to ask for the executor, so each job refuses to run unless it is inside a container (`/.dockerenv`, `/run/.containerenv`) or a pod (`KUBERNETES_SERVICE_HOST`). That is a guard, not a guarantee: a shell executor whose runner itself runs inside a container or pod passes, and a pipeline variable `KUBERNETES_SERVICE_HOST` set on a manual run bypasses it on the parent job (the child jobs get no pipeline variables). The owner chooses the tags and keeps runner volumes and caches off the backport runners.

Tokens (project access tokens, expiry at most one year):

| Token | Role and scopes | Where | Variable |
|---|---|---|---|
| read | Reporter, `read_api` + `read_repository` | every job; repo code in `backport` can reach it | `SCA_GITLAB_READ_TOKEN`, masked, protected |
| write | Developer, `api` + `write_repository` | only the protected environment `sca-backport-publish` (allowed deployers: Maintainers) | `SCA_GITLAB_WRITE_TOKEN`, masked, scoped to that environment |

Trust: the child pipeline gets no pipeline variables (the trigger forwards none; only the template's `PARENT_PIPELINE_ID`), and its scripts hold the engine, image and identity as literals. The parent `sca-backport-evaluate` job (read token only) does see the pipeline variables of a manual run.

Owner steps at onboarding:

- Set "Minimum role to use pipeline variables" (Settings, CI/CD, Variables) to Maintainer, or to no one.
- Make the owner of the backport schedule an allowed deployer of `sca-backport-publish`, else `publish` is refused.
- Create the schedule with the description `sca-backport` (the `schedule` input) on a protected ref, apart from the scan schedule. The project's own jobs run on every schedule, so add `- if: $CI_PIPELINE_SCHEDULE_DESCRIPTION == "sca-backport" || $SCA_BACKPORT_LINE` with `when: never` first in their `rules` (the scan template does this already).
- Protect `release-*` and the development branch (no push for Developers), so the write token can push only the unprotected `sca-backport/*` branches.
- Require a merge request pipeline on the release branches (the repo's CI is the only gate; the backport never merges).
- Check the push rules (author must be a GitLab user, message regex, signed commits): they can reject the bot commits.
- Set the resource group `sca-backport-<project id>` to process mode `oldest_first` (Settings, CI/CD, Resource group; a project setting the template cannot set).
- Create the protected environment `sca-backport-publish` and the two variables; add `.gitlab/sca-backport.toml` (`enabled = true`, `dry_run = true` first).
- Optional: `BASE_REGISTRY_USER` and `BASE_REGISTRY_PASSWORD` for a private base image registry of the policy.

Kill switch: `enabled = false` in the policy (read at the development branch tip by `publish`), or revoke the write token.

## Tools

`sca tools install --dir DIR [--tools trivy,osv-scanner,oras,crane] [--trivy-version vX.Y.Z] [--trivy-sha256 HEX] [--output-dir DIR]` downloads the tools from their GitHub releases into `DIR` (Linux amd64 and arm64; any other platform is an error). The versions and the sha256 of every artifact are one table, `src/sca/tools/pins.py` (Trivy v0.76.2, osv-scanner v2.7.1, oras v1.3.4, crane v0.22.1); the checksums file of a release is not trusted by itself. `DIR` is resolved to an absolute path and has two subdirectories. `DIR/downloads` keeps the verified release artifacts: a file found there is verified again on every run and downloaded again if it does not match, a download that does not match is an error, and any other entry is ignored (never executed or extracted). `DIR/bin` is recreated empty on every run and holds only the binaries just placed from verified artifacts; it is the only directory on `PATH`. A Trivy version that is not in the table needs `--trivy-sha256` (exit 2 otherwise); `--trivy-version` must have the form `vX.Y.Z`. `outputs.json` has `dir` (the absolute path of `DIR/bin`), `downloads` (the absolute path of `DIR/downloads`) and `versions` (tool to version). `sca tools key` takes the same options and writes the outputs `key`, the cache key of the downloads (the platform, the tools and their pinned versions and checksums), and `downloads`. The actions cache `downloads` with `actions/cache` under that key, never the binaries; a poisoned cache is harmless because every cached download is verified again and the binaries are rebuilt from the verified artifacts on every run. The key and install steps of the actions show their annotations and outputs also when the command fails.

`sca toolchain install --toolchain JSON --dir DIR [--output-dir DIR]` provisions the toolchain that `sca backport evaluate` decided for a line (the `toolchain` of its matrix entry: `node`, `npm`, `python`, `poetry`, `uv`, `java`, `gradle`) on Linux amd64 or arm64, for hosts without the GitHub setup actions. It writes `DIR/env.sh` (source it: `PATH`, `JAVA_HOME`, `JAVA_HOME_<v>_<arch>`) and `outputs.json` (`dir`, `env-file`, `path`, `versions`). Node.js is always installed (`lts/*` unless named; `X`, `X.Y`, `X.x`, `X.Y.Z`, `lts/<name>`, `latest`), checked against the `SHASUMS256.txt` of its release; `java` and the four JDKs of `gradle` (11, 17, 21, 25; the last is the default `JAVA_HOME`, as in the action) are the latest Temurin of the feature version, checked against the Adoptium API checksum; `uv` is a pin of the engine (`src/sca/toolchain/kinds.py`, sha256 verified); `python` (`X.Y` or `X.Y.Z`) is a uv managed download that uv checks against its own checksums; `npm` (`npm@MAJOR` through the npm of Node.js) and `poetry` (`poetry==MAJOR.*` by pip in its own venv, on the Python of the line) come from their registries, with the integrity check of npm and only TLS for pip. Other value forms (a Java patch version, a Python range) are an error, never approximated. `uv` is on `PATH` only when the line asks for it.

## Trivy

`sca db --cache-dir DIR [--trivy-db-repository LIST] [--trivy-java-db-repository LIST] [--output-dir DIR]` downloads both Trivy databases into `DIR` with the `trivy` on `PATH`. The repositories (comma separated, tried in order) are the arguments, else `TRIVY_DB_REPOSITORY` and `TRIVY_JAVA_DB_REPOSITORY`, else the defaults in `src/sca/trivy/__init__.py` (mirror.gcr.io, public.ecr.aws, ghcr.io). `db-info.json` in the output dir, the output `db-info` and `summary.md` have `vulnerability_db_updated_at` and `java_db_updated_at`, the object `sca merge --trivy-db-info` reads.

`sca scan --targets-file F --target-id ID --kind fs|image --parts-dir P --cache-dir DIR [--tree DIR] [--registry HOST] [--lockfiles N] [--graph-dir DIR] [--failed REASON] [--output-dir DIR]` scans one Trivy target: `trivy fs .` in `--tree` for a source target (the `trivy.yaml` of the repository is never read: Trivy gets an empty config file), `trivy image REF` for an image. The settings of the profile are environment variables of the engine (`SCAN_ENV` in `src/sca/trivy/__init__.py`: all severities, `os,library`, vulnerabilities only, the full package list, dev dependencies, no ignore file, exit code 0, no database update, timeout 15m); Trivy runs with nothing inherited: no `TRIVY_*`, no Docker config (an empty directory), so only the engine settings and the credentials below configure it; `sca db` runs the same way, with only the repositories. It writes `trivy/<id>.json` (only if the scan is `ok`), `trivy/<id>.status.json` (always: any failure after the arguments were read, a usage error included, leaves a `failed` status, also without a readable `targets.json` when `--failed` is given; `lockfiles` and, for a source target, `ignorefile`), `trivy/<id>.txt` (the table), `trivy/<id>.trivyignore` (if the tree has a `.trivyignore`) and `trivy/<id>.gradle-graph/` (a copy of `--graph-dir`) under `P`. A failed target exits 1 and says `failed` in the output `status`, like a failed step; a bad value (exit 2, the status part is written) is an unreadable targets file, an unknown target, a `--kind` that is not the target's, a source target without `--tree`, a `--registry` that is not a host or half or comma credentials; a missing argument is exit 2 without a status part.

Registry credentials are only `SCA_REGISTRY_USER` and `SCA_REGISTRY_PASSWORD` (both or neither, no comma: Trivy splits them on it). Trivy gets them as `TRIVY_USERNAME` and `TRIVY_PASSWORD` in its environment, never as arguments, and only for an image whose reference host is `--registry`, which must be a host (a dot, a port or `localhost`); every other scan runs without them.

## Tests

```sh
pip install -e . pytest jsonschema
python -m pytest test/sca
```

The tests need Python 3.12 and no network access; `pyyaml` also runs the lint of the backport actions. The tests marked `needs_pm` and `needs_trivy` (real npm, Poetry 1 and 2, uv, Trivy; network) are skipped when a tool is missing. They run in GitHub Actions on every push and pull request to `main`; the job `tools-tests` installs the tools and fails on any skip (`SCA_TEST_NO_SKIP=1`).

## Snyk import

`sca import snyk --input snyk.json --repo OWNER/NAME --ref REF --commit SHA --out report.json [--snyk-version V] [--host HOST]` converts the JSON of `snyk test --all-projects --json` (a list of projects, or one object) to a schema 4 `report.json` (`host` = `--host`, else `SCA_RUN_HOST`, else `github.com`) with one version, the given `ref` (kind `development`). Each Snyk project is a target `snyk:<targetFile>` (`scanner` `snyk`, `kind` `fs`, `packages_scanned` = `dependencyCount`); a project with an `error` is `failed` with the Snyk error code as `reason`. `vulns[]` has one record per (package, vulnerability) over all projects, dependency paths folded: `id` is the first CVE, else the first GHSA, else the Snyk id, `sources` is `["snyk"]`, `ecosystem` is the OSV name of the Snyk `packageManager` (`null` when unknown), and the additive fields `exploit` and `cwe` come from Snyk. `counts` are computed as in `sca merge`; `findings[]` is empty.

`sca java DIR [--provided 11,17,21,25]` prints `{"java": "21", "gradle": "8.10.2", "reason": "..."}`: the highest JDK of the provided set that the Gradle of `DIR/gradle/wrapper/gradle-wrapper.properties` (`distributionUrl`) can run on, per the Gradle compatibility matrix kept in `src/sca/java.py` (Gradle 9+ needs JDK 17+; a newer Gradle than the table runs on the highest provided JDK). Exit 2 with the `reason` when there is no wrapper, no parseable version or no fitting JDK. With `--setup` it also writes `org.gradle.java.installations.fromEnv` (the `JAVA_HOME_<v>_X64`/`_ARM64` variables found for the provided set) to `$GRADLE_USER_HOME/gradle.properties` (default `~/.gradle`) and adds `java_home` to the JSON; exit 2 when the chosen JDK is not installed. The `generate_gradle_lockfiles` action runs it on its working directory and starts Gradle (`--no-daemon`) with that `JAVA_HOME`.

## Snyk scan

`sca snyk plan` and `sca snyk run` are the Snyk scan of a central CI job (GitLab, one job for a list of repos); the scan logic is the engine's, the job only installs the tools and calls them.

`sca snyk plan --repos snyk-repos.json --mode daily|latest [--only IDS|all] [--strict] --out plan.json` reads the list `{"repos": [{"repo": "owner/name", "host": "github.com", "ref": "BRANCH", "job": "sca-scan", "versions": ["dev", "rel", "rel-1", "rc"]}]}` (`host` defaults to `github.com`, any other host is GitLab with the API `https://HOST/api/v4`; `ref` and `job` are for GitLab only, the default job is `sca-scan`; `versions` limits the versions, default all four). Per repo it reads the latest engine report: GitHub = the `sca-report` artifact of the newest completed `sca-scan.yml` run, GitLab = the artifact of the job `job` of the newest completed pipeline on `ref`; `daily` looks at scheduled runs only, `latest` at any event. The run is not checked for age or conclusion, only a present, readable `report.json` counts. `plan.json` has `mode`, `created_utc`, `skipped` (ids of `--only` that are not in the list; `--strict` makes one an error, exit 2) and `repos[]` with `repo`, `host`, `status` (`planned`, `no_base`: no run, no report or no counted version, `failed`: a host read error, reason `<ExceptionType>: <message>`), `reason` and `versions[]` (`ref`, `commit` = `commit_sha` of its `fs` target, `slot`, `engine_packages`, `status`, `reason`). Tokens: `SCA_GITHUB_TOKEN` (github.com) and `SCA_GITLAB_TOKEN` (every other host); a missing one is exit 2. An empty `--only` plans nothing (exit 0).

`sca snyk run --plan plan.json --tools DIR --out out/snyk [--build-user NAME] [--version-timeout MIN] [--deadline MIN]` scans every planned version (the Snyk CLI, Node.js, uv and snyk-to-html from `sca tools install`). Per version: the checkout at the commit (GitHub: a shallow fetch without credentials and `git lfs pull`; GitLab: the archive, read with `SCA_GITLAB_TOKEN`, unpacked safely) and the JDK (`sca java`, a Temurin outside the job image's, checked against the Adoptium checksum) as the current user; then `snyk test --all-projects --json` under `env -i` with only `PATH`, `HOME`, `JAVA_HOME`, `SNYK_TOKEN`, `SNYK_DISABLE_ANALYTICS`, `GPR_USERNAME` and `GPR_PASSWORD`, killed after `--version-timeout` (default 20 minutes, a failed version `timeout`); then snyk-to-html and `sca import snyk`. With `--build-user` (run as root) the Snyk step runs as that user (`runuser -u NAME -- env -i ...`) on a tree owned by it, and after each version the user's processes are killed and its home, its files in `/tmp` and the tree are wiped; without it the Snyk step runs as the current user and only the tree is removed. Before each repo the Snyk CLI, `node` and `uv` are hashed again against the sha256 pinned in the engine (not against a file of the tools directory): a mismatch fails the remaining repos with the reason `tool integrity` and the exit code is 3. A Gradle or Maven graph below half of the engine's package count of the same commit fails the version (`incomplete dependency graph`). `--deadline` (default 160 minutes) fails every version not yet scanned with the reason `time budget`; the exit code stays 0. Output per repo under `OUT/<last segment of the id>/`: `run.json` (`repo`, `status` ok / failed / no_base, `reason`, `tests`, `versions[]`, `refresh` = `REFRESH_ID` when set, `finished_utc`), `report.json` (schema 4, the versions side by side, target ids `snyk:<safe ref>:<file>`; only when a version is ok) and per version `<safe ref>/snyk.json`, `snyk.html`, `snyk.log` (the token replaced by `***`); `<safe ref>` is the ref with every character outside `[A-Za-z0-9._-]` replaced by `-`. Exit 0 once the plan was read (repo and version failures are in `run.json` only), 2 a bad plan or arguments, 3 tool integrity.

`sca tools install --tools snyk,node,uv,snyk-to-html --dir DIR` also installs these tools (they are installed only when named; the default stays the four of the table): the Snyk CLI (table entry, v1.1308.4), Node.js v22.23.5 in `DIR/node` (links `node`, `npm`, `npx` in `DIR/bin`; the archive and its `bin/node` are pinned), the pinned uv, and snyk-to-html 3.7.11 in `DIR/snyk-to-html` by `npm ci --ignore-scripts` from a `package-lock.json` with integrity hashes shipped in the package.

## report.json

`sca_merge_results` writes `report.json` (`schema_version` 4):

- the header: `engine` (the ref of `sca_merge_results` as the runner resolved it: a tag, a branch or a commit SHA; `null` outside GitHub Actions), `repo`, `commit_sha`, `default_branch`, `run_id`, `run_attempt`, `run_url`, `generated_utc`, `event`, `actor`, and, when set, `scan_ref` and `forced_image_scan`;
- `tools`: the versions of Trivy and osv-scanner, the Trivy DBs and the OSV query time;
- `targets[]`: every target with its `status` (`ok`, `failed`, `not_applicable`) and `packages_scanned`; a Trivy image target also has `os` (`{family, name, eosl}` from the Trivy result, `eosl` true for an end-of-life distribution; `null` when the scan has no OS data: failed, `not_applicable`, source targets), the OSV entry does not; the Trivy and the OSV scan of a target are two entries with one id;
- `findings[]`: the raw layer, one finding per vulnerability in one package of one target from one scanner. Fields include `id`, `names`, `published`, `modified`, `cvss`, `severity`, `fixed_version`, `title`, `summary` (the OSV `summary`, `null` for Trivy) and `src_pkg` (the Trivy source package of an OS package, else `null`);
- `versions[]`: the vulnerability records per version;
- `ignores[]` and `ignores_error`: risk acceptance (see below);
- `acceptances[]`, only when `targets.json` has the optional `acceptances` list: the rules of the caller (see Acceptance rules below).

### versions[]

A version is all targets of one ref. Its fields: `ref`, `kind` (`development`, `release`, `candidate`), `latest` (the newest `ok` release), `status`, `targets` (target ids), `counts`, `vulns[]`, `packages[]` and `role`.

A caller whose refs are not semver tags (for example `3.1-prod`) can name the kind of a version with the optional `version_kinds` of `targets.json`: `{"<ref>": "development" | "release" | "candidate"}`. The key is the ref of a target as given, before the leading `v` is stripped; `kind` is the mapped value, else derived from the ref as above. For a mapped version `latest` is decided by `kind == "release"`, an unmapped version keeps the rule by the spelling of the ref. A ref without a target is ignored; any other value than the three kinds stops the merge with an error.

- `status` is `failed` only when a scan of one of its targets failed (Trivy, or OSV `failed`). `ok` does not mean every target was scanned: a `not_applicable` target (for example an image not published for the tag yet) does not fail the version; read the statuses in `targets[]` for the coverage. A `failed` version keeps the records and counts of its `ok` targets, so they are partial.
- `counts`: `c`, `h`, `m`, `l`, `unknown` (severities), `all` and `fixable`, computed from the `vulns[]` of the version. The unit is one vulnerability in one package.
- `vulns[]`, sorted by the key `(class, norm(pkg), id)`, where `norm(pkg)` is the package name in lowercase with each run of `-`, `_` and `.` turned into one `-`; the package version and the ref are not part of it. A record: `id`, `names`, `pkg`, `class` (`lang` for an application dependency, `os` for an image OS package), `severity`, `fixed`, `dev`, `installed`, `where` (target ids), `sources` (`trivy`, `osv`), `published` (the earliest date among the findings, or `null`), `modified` (the latest date among the findings, or `null`), `cvss` (`{score, vector, source}` of the first finding that has a score, else of the first with a vector, else `null`; scores come from Trivy only (v3 before v4, vendor order nvd, ghsa, redhat, then by name), an OSV-only record has a vector and a `null` score), `aliases` (the other ids the scanners list for it that are not in `names`, display only: never used for merging or acceptance), `ecosystem` (the OSV ecosystem name to query OSV with: the one of an OSV finding, else mapped from the Trivy type of a `lang` record, else `null`), `relationship` (`direct` over `indirect`, else the first known value, or `null`), `locations` (manifest or file paths) `accepted` (`{"until": "YYYY-MM-DD"}` or `null`), then `pkg_key`, `src_pkg` and `title` (see below). The url is not on the record: the findings of a record are those of the version's targets with the same `class`, `norm(pkg)` and an `id` that is in the record `names` (exact: every finding id is its own first name, and findings merge into a record when their names intersect).
- `packages[]`, sorted by `(class, norm(pkg))`: for every package that has a record in any version of the run, one entry per version with `pkg`, `class`, `installed` (the versions present in the targets of this version) and `where` (the target ids), then `pkg_key` and `src_pkg` (see below). The package is listed whether or not it is vulnerable in this version, so a package that is clean in one version and vulnerable in another shows what each runs. `installed` is sorted as strings, not by version. `[]` in both fields means the package is in none of the `ok` targets of the version; a `failed` or `not_applicable` target is not evidence of absence (read the statuses in `targets[]`). The source is the Trivy package lists of the `ok` targets (language and OS) plus the version's own records; a `failed` or `not_applicable` target adds nothing. Packages without any record are not listed.

Fields added to the end of the objects of `versions[]` (the new fields of `findings[]` are listed above and in the table below; nothing else of the report changed except the `.trivyignore` rule for a scan-tag run under Risk acceptance):

- `versions[].role`: `dev` for every version of kind `development`, `rc` for every `candidate`; of the `release` versions `rel` for the newest ref of the newest release line (major.minor) and `rel-1` for the newest ref of the line before it; `null` for any other version (a third line or older, a second ref of a line, a ref without major.minor).
- `pkg_key` on `vulns[]` and `packages[]`: `norm(pkg)`, the key the engine groups by (lowercase, each run of `-`, `_`, `.` as one `-`); `pkg` keeps its spelling.
- `src_pkg` on `vulns[]` and `packages[]`: the Trivy source package (`SrcName`) of an OS package, `null` for a language package or when Trivy gives none; `pkg` of an OS record stays the binary name. A record takes the value of its first Trivy finding that has one; a package the first value any of its records has.
- `title` on `vulns[]`: the Trivy `Title` of the record's findings, else the OSV `summary` (never its details), whitespace collapsed to single spaces; the first non-empty, Trivy first; `null` when there is none.

- `upgrades` on `vulns[]` (v0.8.1): per value of the record's `installed`, in version order (versions that cannot be parsed last, in string order), `{installed, target, reason}`. `target` is the version to upgrade to by the upgrade rule (`sca.rules.upgrade_target`, `allow_major` none, over all records of the same package and class in the same version that contain this installed version; the versions the development versions run are the evidence, and only when development fixes every one of those records). It is the package-wide fact: the target of a plan or pull request can differ from it (filters, accepted records, `allow-major`, several development versions); `reason` is `null` exactly when `target` is set, else `needs_major` (major: the first component, the first two for `0.x`, none for a calendar version whose first component has four digits or more), `no_fixed_version`, `version_unparsable` or, for an `os` record with a fixed version, `image_rebuild`. Within one version, package and installed version: with development evidence every record gets the group's target (or reason); without it a record with no fixed version above the installed version has `no_fixed_version`, and the others share the group's target or reason.
- `dev_state` on `vulns[]` (v0.8.1): what the development versions say about the record: `fixed`, `removed`, `open` or `incomplete` (development was not scanned completely in every kind of target the record was found in); `null` on the records of a development version and when the run has no development version. Several development versions count as their union.

### Fields added in v0.8.0

`schema_version` stays 4: every addition is a new optional field or input; nothing is renamed, retyped or removed, and a report made without the new inputs differs from v0.7.0 only by these fields.

| Path | Type | What it is |
|---|---|---|
| `versions[].role` | string or null | `dev`, `rc`, `rel`, `rel-1` or `null`, from `kind` and the version order. |
| `versions[].vulns[].pkg_key` | string | `norm(pkg)`, the key the engine groups by. |
| `versions[].packages[].pkg_key` | string | The same for a package entry. |
| `versions[].vulns[].src_pkg` | string or null | The Trivy source package of an OS package. |
| `versions[].packages[].src_pkg` | string or null | The same for a package entry. |
| `versions[].vulns[].title` | string or null | The Trivy title, else the OSV summary. |
| `versions[].vulns[].accepted` | object or null | `{until}`, now also from an acceptance rule of the caller. |
| `acceptances[]` | list | The rules of the caller with `expired`, `bad_expiry`, `bad_rule`, `matched`; only when `targets.json` has `acceptances`. |
| `findings[].accepted` | object | `{until, reason, rule}`; only on a finding a rule accepted. |
| `findings[].summary` | string or null | The OSV `summary`; `null` for Trivy. |
| `versions[].vulns[].upgrades` | list | v0.8.1: `{installed, target, reason}` per installed version of the record. |
| `versions[].vulns[].dev_state` | string or null | v0.8.1: `fixed`, `removed`, `open`, `incomplete` or `null`. |
| `findings[].src_pkg` | string or null | The Trivy `SrcName`; `null` otherwise. |
| `ignores_error` | string or null | `null` also when the run has no source target (images only). |

How the records are made. The findings of a version for one package merge into one record when their `names` intersect; `names` are the id and the real aliases of one vulnerability.

- Trivy: the id is `VulnerabilityID`; `names` is the id alone.
- OSV library advisories (`lang`): the id is the smallest CVE among the ids and aliases of the advisory, so a GHSA and its CVE are one record from the first day; without a CVE, the first id. `names` are the ids and aliases (CVE, GHSA, PYSEC, GO, RUSTSEC).
- OSV OS groups (`os`): one record per own CVE of the group (`UBUNTU-CVE-Y-N` reads as `CVE-Y-N`), with the fields of the member record of that CVE (a record with an Ubuntu priority is preferred). The CVEs that are only aliases of the group are not records: they are the list of a bulletin, not names of this package's vulnerabilities. A group of bulletins alone (`USN-...`) gives one record with the bulletin id and severity `UNKNOWN`.
- Severity: the worst Trivy rating among the record's findings, else the worst OSV rating. An OSV-only `os` record takes the Ubuntu priority of its member (`negligible` as `LOW`); other distributions give no priority, so `UNKNOWN`.
- `fixed` joins the fixed versions of the findings (Trivy first); `dev` is true only when every finding is for a development-only package.

## Risk acceptance

The engine reads the `.trivyignore` of the default branch (else of the only source target of the run, so a run whose source is a version reads it too: a scan-tag run honours the `.trivyignore` of that tag without any new input, which is an intended change of v0.8.0) and marks the records of every version; no finding is removed, and the scheduled scan itself does not apply ignores. The workflow passes the file and states `ignorefile` (`present`, `absent`, or `null` when the checkout failed) in the `status.json` of that source target.

- The grammar is the plain Trivy one: the first field of a line is the id, the first `exp:YYYY-MM-DD` counts, a line with a bad date does not act (the file as a whole is still read), a comment is a whole line starting with `#`, blank lines are skipped.
- `reason`: the text of the comment lines directly above a line (leading `#` and spaces dropped, joined by a space), `null` when there is none. A blank line or another ignore line ends the block. It is information for readers and never acts.
- A line accepts a record only with an acting `exp:` (the date is after the day of the run; on the day itself it no longer acts), and only when its id equals the `id` or one of the `names` of the record. It matches in every version of the run. The matching is by id and names only, so it can be wider than the Trivy gate itself: purl and path scoping on a line is not applied.
- Intended differences from Trivy: a line without `exp:` is not an acceptance here (Trivy ignores such a vulnerability forever); when several lines name one vulnerability, the earliest acting date wins (Trivy takes the first match).
- `ignores[]`: per line `id`, `until`, `expired`, `bad_expiry`, `no_expiry`, `matched` (the line matched a record of any version) and `reason`.
- `ignores_error` is `null` (with `ignores` `null` too when the run has no source target at all, for example images only), or the reason `ignores` is `null` (no `.trivyignore` line accepts a record then): `the workflow does not pass the ignore file`, `no readable status file for <id>` (the `status.json` of the default-branch source target is missing, unreadable or not a JSON object), `unexpected ignorefile value: ...`, `checkout failed`, `no default-branch target in this run` (several source targets and none on the default branch), or the file could not be read.
- `.trivyignore.yaml` is not read.

### Acceptance rules

A caller that keeps its risk decisions outside the repository adds an optional `acceptances` list to `targets.json` before the merge. Each rule has `targets` (ids of Trivy targets, source or image), `package`, optional `class` (`os` or `lang`: only that kind of package), `ids` (optional list of vulnerability ids; missing or empty: every vulnerability of the package), `expires` (`YYYY-MM-DD`) and `reason`; other keys (for example `approved_by`, `ticket`, `scope`) are passed through unchanged. The engine sets no policy on the date (no limit on how far it is) and does not validate the rules file as a whole; a rule with a missing or unreal date is flagged and does not act. A rule of the wrong shape (`package` not a string, `targets` not a list of strings, `ids` present but not a list of strings, `class` present but not a string, or an entry that is not a mapping) is kept in `acceptances[]` with `bad_rule: true`, never acts, and does not stop the report; an entry that is not a mapping is kept under `rule`.

- A rule acts until the day of its `expires` (UTC, the date of the report; on the day itself it no longer acts). A package matches as the merge groups it: a `lang` package by `norm(pkg)`, an `os` package by its exact name. With `ids`, a finding matches when any of the names of its merged vulnerability (the findings of the same target, package and version whose names intersect) is listed, so an OSV id accepts the Trivy finding of the same vulnerability too.
- A matching finding gets `accepted`: `{until, reason, rule}`, where `rule` is the index in `acceptances[]`. Several rules: the earliest `expires` wins. No finding is removed.
- A record of `versions[].vulns[]` gets `accepted: {until}` only when every finding of the record is accepted by rules; when a `.trivyignore` line names the record too, the earliest `until` of the two wins.
- `acceptances[]` is every rule as given plus `expired`, `bad_expiry`, `bad_rule` and `matched` (the findings it accepted). The summary lists expired rules, rules with a bad date, malformed rules and rules that matched nothing under `Acceptance rules`. `ignores[]` is not touched by rules.
- Without `acceptances` in `targets.json` the report has no `acceptances` key and is unchanged.

## Versioning

Releases are git tags `vX.Y.Z`. v0.8.0 keeps schema 4 and only adds to it (see Fields added in v0.8.0; the changes are listed in `CHANGELOG.md`). Schema 4 itself was a breaking change in v0.7.0: the `counts` block is gone (the numbers are in `versions[].counts`), and `findings[]` changed too: a Trivy finding's id is `VulnerabilityID` (no longer the lowest CVE among `VulnerabilityID` and `VendorIDs`); an OSV `os` group gives one finding per own CVE with that member's Ubuntu priority, fixes and date (was one finding per group with the group's CVSS bucket); a bulletin-only group gives one `UNKNOWN` finding with the smallest bulletin id. Consumers therefore branch on `schema_version`. Consumers pin a tag, for example:

```yml
- uses: epam/ai-dial-sec-sca/actions/sca_merge_results@v0.8.0
```

The third-party actions are pinned by commit SHA. Trivy, osv-scanner, oras and crane are pinned by version and by the sha256 of the artifact in `src/sca/tools/pins.py`, verified on every install.

## License

Apache-2.0, see [LICENSE](LICENSE).
