#!/usr/bin/env bash
# Resolves all dependencies of the Gradle build in the current directory and writes gradle.lockfile files and the dependency graph
# (see lockfiles.init.gradle). The one code path of the action generate_gradle_lockfiles (the daily scan) and of the closure by versions
# of `sca backport` (RD16, in a scratch tree). Input environment: GPR_USERNAME, GPR_PASSWORD, GRAPH_DIR, GITHUB_OUTPUT, optional PYTHON (the interpreter of the engine), GRADLE_ATTEMPT_TIMEOUT, GRADLE_RETRY_PAUSES.
# On a failed resolution the last line of stdout is `gradle-failure: rate-limit` (the logs of the attempts show HTTP 429) or `gradle-failure: resolution`.
# The action step ran under `bash -eo pipefail`: a failed gradlew must fail the `| tee` pipeline of the retry loop
set -eo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONPATH="$here/../.."
# The graph files of an earlier run would be mixed up with the new ones
if [ -d "$GRAPH_DIR" ] && [ -n "$(ls -A "$GRAPH_DIR")" ]; then
  echo "::error::Graph directory $GRAPH_DIR is not empty"
  exit 1
fi
mkdir -p "$GRAPH_DIR"
# The JDK that the wrapper Gradle runs on; the JDK set stays detectable for toolchains
choice=$("${PYTHON:-python}" -P -m sca java . --setup) || { echo "::error::$(printf '%s' "$choice" | jq -r .reason)"; exit 1; }
printf '%s' "$choice" | jq -r .reason
export JAVA_HOME=$(printf '%s' "$choice" | jq -r .java_home)
export PATH="$JAVA_HOME/bin:$PATH"
# 3 attempts of at most 15 min with pauses of 30 s and 90 s, only when an attempt timed out or the log shows a repository outage or rate limit (429, 5xx, timeout)
# GRADLE_ATTEMPT_TIMEOUT and GRADLE_RETRY_PAUSES (the pauses before the 2nd and the 3rd attempt) override the defaults (`sca backport` sets the timeout from its budget)
log=$(mktemp)
for pause in ${GRADLE_RETRY_PAUSES:-30 90} 0; do
  rm -f "$GRAPH_DIR"/*.json
  timeout "${GRADLE_ATTEMPT_TIMEOUT:-15m}" ./gradlew --no-daemon --init-script "$here/lockfiles.init.gradle" -Pai.dial.sca.graphDir="$GRAPH_DIR" resolveAndLockAllConfigurations --write-locks 2>&1 | tee "$log" && break
  rc=${PIPESTATUS[0]}
  [ "$rc" -eq 124 ] && echo "Gradle: attempt timed out after ${GRADLE_ATTEMPT_TIMEOUT:-15m}" >&2
  if [ "$pause" -eq 0 ] || { [ "$rc" -ne 124 ] && ! grep -qE 'status code (429|5[0-9][0-9])|Read timed out|Connect timed out|Connection reset|Remote host terminated' "$log"; }; then
    echo "::error::Gradle failed to resolve dependencies"
    if grep -qE 'status code 429' "$log"; then echo "gradle-failure: rate-limit"; else echo "gradle-failure: resolution"; fi
    exit 1
  fi
  echo "Gradle: network failure, retry in $pause s" >&2
  sleep "$pause"
done
count=$(find . -name gradle.lockfile -type f | wc -l)
echo "Generated lockfiles: $count"
if [ "$count" -eq 0 ]; then
  echo "::error::No gradle.lockfile files were generated"
  exit 1
fi
graphs=$(find "$GRAPH_DIR" -name '*.json' -type f | wc -l)
echo "Generated dependency graphs: $graphs"
if [ "$graphs" -eq 0 ]; then
  echo "::error::No dependency graph files were generated"
  exit 1
fi
{
  echo "lockfiles=$count"
  echo "graph-dir=$GRAPH_DIR"
} >> "$GITHUB_OUTPUT"
