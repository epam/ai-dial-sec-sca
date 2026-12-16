# Recorded lines (record/replay)

`test_replay.py` runs `job.execute` of every recorded case offline, twice, and compares both outputs with `golden/backport.json` and
`golden/pr-body.md`. The seams are in `../../replay.py`; nothing is fetched, a request the cassette lacks raises.

The cases hold the history and the answers of other repos (git packs, cassettes), so they are **not in this repository**. They live in a
local directory, one subdirectory per case; point `SCA_REPLAY_DIR` at it:

```
SCA_REPLAY_DIR=/path/to/replay PYTHONPATH=src python -m pytest test/sca/backport/test_replay.py
```

Without it the golden, frozen-repo and per-case secret tests skip with that reason. The harness tests (strict replay, URL normalisation, scrub,
secret check, tool seams, freeze and thaw) always run, on small synthetic cassettes built in a temporary directory.

```
<case>/case.json       repo, line, dev branch, optional extra policy text
<case>/policy.toml     the policy of the recording (schedule = the weekday of the recording)
<case>/cassette.json   meta (now, shas) and the answers of every seam
<case>/git/            shallow, packed-refs and one pack of the frozen repo (real shas)
<case>/golden/         backport.json and pr-body.md (reviewed by hand)
```

What a cassette holds (all keyed, the order of the calls does not matter; the same call returns the same answer):

- `http`: GitHub and the package/image registries. Key = method + normalised URL (+ `[auth]` when the request carries an Authorization
  header, + hash of a POST body). Kept per answer: status, the headers the code reads (`link`, `location`, `retry-after`, `etag`,
  `content-type`, `www-authenticate`, `docker-content-digest`, `x-ratelimit-*`), the body (text; deflated when over 64 KB). Never stored:
  `authorization`, cookies, query strings of signed URLs, registry pull tokens. npm and PyPI documents are cut to what
  `Registry.load` reads (versions, publish times, yanked).
- `runner`: the Trivy JSON of a manifest scan, keyed by the hash of (path, sha256) of the files of the tree. `images`: the image scan,
  keyed by (ref, platform). `locks`: a package manager run (poetry, npm, uv), keyed by (command, hashes of the files of its directory),
  with its exit code, output and the files it changed. A failing tool is recorded and raises the same error on replay.
- `now`: the instant of the recording; the registry clock, the run and the date of every commit the engine makes (so new shas repeat).

Git: the frozen repo holds the merge base of Base and Dev and everything above it (`--shallow-exclude` the parents of the merge base, so
the cut follows the graph). If a run needs an older commit, replay fails loudly; record again.

## Recording (manual)

Needs a read-only token, the pinned Trivy (`ownscan.PINNED`) with its database, git, and the package managers the line needs (Poetry of
the major of the lock, npm of the major of the repo, uv). Linux; a container is the easy way (the engine installs the pinned Trivy with
`sca tools install --tools trivy --dir D` and the database with `sca db --cache-dir C`; `get.trivy.dev` is not used).

```
SCA_REPLAY_DIR=/path/to/replay GITHUB_TOKEN=$(gh auth token) PYTHONPATH=src:test/sca/backport python test/sca/backport/replay.py record <case>
```

A new case is a directory with `case.json` only. The run is a dry run against the live repo, so the data is of the day of the recording:
goldens of a case are rewritten by a new recording and must be reviewed again.

## Cases (local, recorded 2026-12-16)

| case | repo@line | ecosystem | size | what it exercises |
|---|---|---|---|---|
| `poetry-adapter-dial-0.21` | ai-dial-adapter-dial@0.21 | Poetry 2 + image lane | 1.1 MB | two Poetry picks (full, part), a major hold, a skipped already-present pick, a base-image digest refresh of a Dockerfile with two FROM lines on one image |
| `npm-react-file-manager-0.5` | ai-dial-react-file-manager@0.5 | npm | 2.2 MB | four full picks of lock-only bumps, `npm ci --dry-run` solver check and `npm install --package-lock-only` runs, a transitive no-direct-path |
| `gradle-app-controller-0.5` | ai-dial-app-controller@0.5 | Gradle (build.gradle, no lock) + image lane | 1.9 MB | no dependency pick applies; two-stage Dockerfile, every OS id image scan of the new base succeeds (11 expected), Maven-side `pending-release` |
| `poetry-openapi-to-mcp-0.3` | ai-dial-openapi-to-mcp@0.3 | Poetry 2 (Python 3.13 line) | 1.5 MB | one part pick, an empty pick, a bump that fails the solver (`skip: lock`), image lane; recorded with Python 3.13 (the line requires it) |
| `uv-mcp-gateway-0.1` | ai-dial-mcp-gateway@0.1 | uv + image lane | 3.0 MB | the only public line with a `uv.lock`: no dev commit applies, so no `uv` command ran; lock parse, no-direct-path, image-unfixed |

Dropped: Maven (none of the epam lines surveyed uses `pom.xml`: all Java ones are Gradle; the one Gradle line with pick traffic, ai-dial-analytics@0.23, froze at 17 MB, over
the 5 MB budget: its frozen history and the GitHub answers are big) and a Gradle line with real bumps (same reason). The uv line exercises no `uv` command (see above):
a uv pick or bump needs a line whose dev commits touch `uv.lock`, and none is public today. The tools of the recording: Trivy v0.76.2 (`ownscan.PINNED`),
Poetry 2.1.1, npm 10 (Node 18 of the container: `EBADENGINE` warnings in the recorded output), uv; Linux container.

Recorded 2026-12-16 against the live repos; the frozen repos hold the history from the merge base of the line up.

