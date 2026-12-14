"""Dev commits that may be picked: the first-parent chain of Dev above the merge-base
with Base, judged by paths only (no clone), with the caps of the need hash."""

from __future__ import annotations

import fnmatch
import posixpath
import re
from dataclasses import dataclass

from .ghapi import GitHub

DEPENDENCY_FILES = (
    "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "requirements*.txt", "constraints*.txt", "pyproject.toml", "poetry.lock", "uv.lock", "Pipfile",
    "Pipfile.lock", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts",
    "gradle.properties", "libs.versions.toml", "*.lockfile", "gradle-wrapper.properties", "pom.xml",
)
LOCKFILES = (
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock",
    "Pipfile.lock", "*.lockfile",
)
MAX_COMMITS = 500  # beyond these the need hash is not used to skip (the clone decides)
MAX_FILES = 300
PAGE = 100
TRAILER = re.compile(r"\((?:cherry picked from commit|dependency part of commit) ([0-9a-f]{40})\)")


def matches(path: str, patterns: tuple[str, ...]) -> bool:
    name = posixpath.basename(path)
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)


def is_dep(path: str) -> bool:
    return matches(path, DEPENDENCY_FILES)


def is_lock(path: str) -> bool:
    return matches(path, LOCKFILES)


@dataclass(frozen=True)
class Candidates:
    merge_base: str
    eligible: tuple[str, ...]  # sorted shas of the candidates that touch a dependency file
    capped: bool  # a cap was exceeded: ``eligible`` is not complete


def first_parent_chain(commits: list[dict], merge_base: str, dev: str) -> list[str]:
    """The shas from Dev down to (not including) the merge-base along ``parents[0]``, oldest first."""
    parents = {c["sha"]: [p["sha"] for p in c["parents"]] for c in commits}
    chain, sha = [], dev
    while sha != merge_base and parents.get(sha):
        chain.append(sha)
        sha = parents[sha][0]
    return chain[::-1]


def find(gh: GitHub, repo: str, base: str, dev: str) -> Candidates:
    path = f"repos/{repo}/compare/{base}...{dev}"
    commits, page = [], 1
    while True:
        answer = gh.get(f"{path}?per_page={PAGE}&page={page}")
        merge_base = answer["merge_base_commit"]["sha"]
        if answer["total_commits"] > MAX_COMMITS:
            return Candidates(merge_base, (), True)
        commits += answer["commits"]
        if not answer["commits"] or len(commits) >= answer["total_commits"]:
            break
        page += 1
    eligible = []
    for sha in first_parent_chain(commits, merge_base, dev):
        files = gh.get(f"repos/{repo}/commits/{sha}")["files"]
        if len(files) >= MAX_FILES:
            return Candidates(merge_base, tuple(sorted(eligible)), True)
        if any(is_dep(p) for f in files for p in (f["filename"], f.get("previous_filename", ""))):
            eligible.append(sha)
    return Candidates(merge_base, tuple(sorted(eligible)), False)


def named(messages: list[str]) -> set[str]:
    """The dev shas that commit messages name in a pick trailer."""
    return {sha for message in messages for sha in TRAILER.findall(message)}
