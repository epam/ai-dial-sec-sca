"""Hostile-input corpus (M5b): lockfiles, manifests, Dockerfiles, git history, GitHub data and registry answers built to break the parsers. Every case
ends in a defined result (a value, a reason code, or an error the job reports as ``failed``): never an undefined exception, a hang (every case
is bounded by ``bounded``), a write outside the tmp dir or a shell interpretation. The data is in ``data/hostile/`` where it is a file."""

import io
import json
import subprocess
import sys
import threading
import xml.etree.ElementTree as ET
import zipfile
from datetime import timedelta
from pathlib import Path

import pytest
from fakes import FakeGitHub, FakeRegistry
from sim import Sim
from worlds import NOW

from sca.backport import cli, findings, gitrepo, image, job, picks, reconcile, state
from sca.backport import registry as registry_module
from sca.backport.ghapi import GitHub, GitHubError, Response
from sca.backport.gitrepo import Git
from sca.backport.gradle import Poms
from sca.backport.locks import parse as lockparse
from sca.backport.registry import Registry, RegistryError

DATA = Path(__file__).parent / "data" / "hostile"
DEFINED = job.FAILURES  # what ``execute`` turns into the code ``failed``


def bounded(call, seconds: float = 60):
    """The result of ``call()``, or a failure when it does not return in time (a hang)."""
    box: list = []

    def target():
        try:
            box.append(("ok", call()))
        except BaseException as error:  # noqa: BLE001 - re-raised below
            box.append(("error", error))

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(seconds)
    assert box, f"no answer in {seconds} s (hang)"
    kind, value = box[0]
    if kind == "error":
        raise value
    return value


def data(name: str) -> str:
    return (DATA / name).read_text(encoding="utf-8")


# lockfiles ---------------------------------------------------------------------------------------------------------------------------------

NPM_ENTRY = {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "sha512-x"}


def npm(packages) -> str:
    return json.dumps({"name": "app", "lockfileVersion": 3, "packages": packages})


LOCKS = [  # (id, path, text): the result is a Lock or a LockError
    ("npm-not-json", "package-lock.json", "{not json"),
    ("npm-truncated", "package-lock.json", '{"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"vers'),
    ("npm-json-list", "package-lock.json", "[1, 2, 3]"),
    ("npm-json-null", "package-lock.json", "null"),
    ("npm-deep-nesting", "package-lock.json", "[" * 200000 + "]" * 200000),
    ("npm-deep-objects", "package-lock.json", '{"a":' * 100000 + "1" + "}" * 100000),
    ("npm-packages-is-list", "package-lock.json", '{"lockfileVersion": 3, "packages": [1]}'),
    ("npm-version-is-list", "package-lock.json", npm({"node_modules/a": {"version": ["1"], "integrity": "x"}})),
    ("npm-entry-is-string", "package-lock.json", npm({"node_modules/a": "1.0.0"})),
    ("npm-dotdot-path", "package-lock.json", npm({"../../etc/passwd": NPM_ENTRY, "node_modules/../../x": NPM_ENTRY})),
    ("npm-absolute-path", "package-lock.json", npm({"/etc/passwd": NPM_ENTRY, "C:\\Windows\\x": NPM_ENTRY})),
    ("npm-unknown-host", "package-lock.json", npm({"node_modules/a": {**NPM_ENTRY, "resolved": "https://evil.example/a-1.0.0.tgz"}})),
    ("npm-file-url", "package-lock.json", npm({"node_modules/a": {**NPM_ENTRY, "resolved": "file:///etc/passwd"}})),
    ("npm-git-url", "package-lock.json", npm({"node_modules/a": {**NPM_ENTRY, "resolved": "git+ssh://git@evil.example/a.git#abc"}})),
    ("npm-no-integrity", "package-lock.json", npm({"node_modules/a": {"version": "1.0.0", "resolved": NPM_ENTRY["resolved"]}})),
    ("npm-no-version", "package-lock.json", npm({"node_modules/a": {"resolved": NPM_ENTRY["resolved"], "integrity": "x"}})),
    ("npm-duplicate-keys", "package-lock.json", '{"lockfileVersion": 2, "lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1"}, "node_modules/a": {"version": "2"}}}'),
    ("npm-control-chars", "package-lock.json", npm({"node_modules/a\u0000b": {**NPM_ENTRY, "resolved": "https://registry.npmjs.org/a\u0000/x"}})),
    ("npm-version-4", "package-lock.json", '{"lockfileVersion": 4, "packages": {}}'),
    ("npm-version-string", "package-lock.json", '{"lockfileVersion": "3", "packages": {}}'),
    ("npm-version-bool", "package-lock.json", '{"lockfileVersion": true, "packages": {}}'),
    ("npm-huge-entry-count", "package-lock.json", npm({f"node_modules/p{i}": {**NPM_ENTRY, "version": f"1.0.{i}"} for i in range(150000)})),
    ("npm-bom-and-nan", "package-lock.json", '\ufeff{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": NaN}}}'),
    ("poetry-not-toml", "poetry.lock", "[[package\nname ="),
    ("poetry-duplicate-key", "poetry.lock", '[[package]]\nname = "a"\nname = "b"\nversion = "1"\n'),
    ("poetry-duplicate-table", "poetry.lock", '[metadata]\nlock-version = "2.0"\n[metadata]\nlock-version = "2.1"\n'),
    ("poetry-package-is-table", "poetry.lock", '[package]\nname = "a"\nversion = "1"\n'),
    ("poetry-package-no-name", "poetry.lock", '[[package]]\nversion = "1"\n'),
    ("poetry-source-evil", "poetry.lock", '[[package]]\nname = "a"\nversion = "1"\n[package.source]\ntype = "url"\nurl = "http://evil.example/a.whl"\n'),
    ("poetry-source-is-string", "poetry.lock", '[[package]]\nname = "a"\nversion = "1"\nsource = "x"\n'),
    ("poetry-files-not-list", "poetry.lock", '[[package]]\nname = "a"\nversion = "1"\nfiles = "x"\n'),
    ("poetry-dotdot-path", "poetry.lock", '[[package]]\nname = "../../x"\nversion = "1"\n[package.source]\ntype = "directory"\nurl = "../../etc"\n'),
    ("poetry-huge-count", "poetry.lock", "".join(f'[[package]]\nname = "p{i}"\nversion = "1.0.{i}"\n' for i in range(60000))),
    ("poetry-deep-inline", "poetry.lock", "a = " + "[" * 100000 + "]" * 100000),
    ("uv-not-toml", "uv.lock", "version = = 1"),
    ("uv-package-is-int", "uv.lock", "version = 1\npackage = 3\n"),
    ("uv-source-registry-evil", "uv.lock", 'version = 1\n[[package]]\nname = "a"\nversion = "1"\nsource = { registry = "https://evil.example/simple" }\n'),
    ("uv-source-path-outside", "uv.lock", 'version = 1\n[[package]]\nname = "a"\nversion = "1"\nsource = { directory = "../../../etc" }\n'),
    ("uv-source-empty", "uv.lock", 'version = 1\n[[package]]\nname = "a"\nversion = "1"\nsource = {}\n'),
    ("uv-sdist-no-hash", "uv.lock", 'version = 1\n[[package]]\nname = "a"\nversion = "1"\nsdist = { url = "https://files.pythonhosted.org/a.tar.gz" }\n'),
    ("uv-wheels-not-list", "uv.lock", 'version = 1\n[[package]]\nname = "a"\nversion = "1"\nwheels = 4\n'),
    ("not-a-lockfile", "yarn.lock", "# yarn lockfile v1\n"),
    ("empty-npm", "package-lock.json", ""),
    ("nul-bytes", "poetry.lock", "\u0000" * 1000),
]


@pytest.mark.parametrize(("path", "text"), [pytest.param(p, t, id=i) for i, p, t in LOCKS])
def test_a_hostile_lockfile_parses_or_is_refused_with_a_lock_error(path, text):
    try:
        lock = bounded(lambda: lockparse.parse(path, text))
    except lockparse.LockError:
        return
    assert lock.entries is not None and all(isinstance(e.name, str) for e in lock.entries)


@pytest.mark.parametrize("name", ["package-lock-evil-host.json", "package-lock-dotdot.json"])
def test_a_lockfile_entry_from_another_host_or_path_is_a_new_source(name):
    """The corpus files are real lockfiles of ``data/hostile``; their entries are not on the allowed hosts."""
    text = data(name)
    head, empty = lockparse.parse("package-lock.json", text), lockparse.parse("package-lock.json", "")
    assert lockparse.new_sources(head, empty, empty, ["registry.npmjs.org"]) != []


# manifests and Gradle ----------------------------------------------------------------------------------------------------------------------


class Line:
    """A repo with a release branch (Base) and a development branch (Dev) from one root commit; ``run`` is ``picks.run`` on it."""

    def __init__(self, repo, files):
        self.repo = repo
        repo.commit("root", files)
        repo.branch("release")
        repo.git("checkout", "-q", "main")

    def dev(self, message, files, author=None):
        return self.repo.commit(message, files, author=author)

    def run(self, registry=None, records=()):
        return picks.run(Git(self.repo.path), "release", "main", Poms(registry or FakeRegistry(NOW)), list(records), age=None)


def defined(stack) -> bool:
    return all(p.code in picks_codes() for p in stack.picks)


def picks_codes() -> set[str]:
    return set(state.CODES) | {"picked: full", "picked: part"}


PKG = '{"name": "app", "dependencies": {"lodash": "^1.0.0"}}\n'
MANIFESTS = [  # (id, file, text before, text after)
    ("package-json-not-json", "package.json", PKG, "{ nope"),
    ("package-json-list", "package.json", PKG, "[1, 2]"),
    ("package-json-null-deps", "package.json", PKG, '{"dependencies": null}'),
    ("package-json-dep-is-list", "package.json", PKG, '{"dependencies": {"lodash": ["^1"]}}'),
    ("package-json-dep-is-object", "package.json", PKG, '{"dependencies": {"lodash": {"a": 1}}}'),
    ("package-json-weird-ranges", "package.json", PKG, '{"dependencies": {"lodash": "latest", "b": "git+https://evil.example/x.git", "c": "file:../../x", "d": "^^1..2", "e": "' + "9" * 5000 + '"}}'),
    ("package-json-huge-deps", "package.json", PKG, json.dumps({"dependencies": {f"p{i}": "1.0.0" for i in range(20000)}})),
    ("package-json-deep", "package.json", PKG, "[" * 100000),
    ("package-json-dup-keys", "package.json", PKG, '{"dependencies": {"lodash": "1.0.0", "lodash": "2.0.0"}, "dependencies": {}}'),
    ("pyproject-not-toml", "pyproject.toml", "[project]\ndependencies = []\n", "[project\n"),
    ("pyproject-dep-is-int", "pyproject.toml", "[project]\ndependencies = []\n", "[project]\ndependencies = 3\n"),
    ("pyproject-poetry-garbage", "pyproject.toml", "[tool.poetry.dependencies]\npython = '^3.11'\n", "[tool.poetry.dependencies]\npython = [[]]\nx = { version = 4 }\n"),
    ("requirements-garbage", "requirements.txt", "six==1.0\n", "six==\n==1\n-r requirements.txt\n--index-url\n\x00\n"),
    ("gradle-property-loop", "build.gradle", "dependencies { implementation 'a:b:1.0' }\n", "ext.a = b\next.b = a\ndependencies { implementation \"x:y:${a}\" }\n"),
    ("gradle-properties-loop", "gradle.properties", "v=1\n", "x=${y}\ny=${x}\nv=${v}\n"),
    ("gradle-self-reference", "gradle.properties", "v=1\n", "v=${v}${v}${v}\n"),
    ("gradle-unparsable-version", "build.gradle", "dependencies { implementation 'a:b:1.0' }\n", "dependencies { implementation 'a:b:not a version at all' }\n"),
    ("gradle-kts-garbage", "build.gradle.kts", 'dependencies { implementation("a:b:1.0") }\n', 'dependencies { implementation("a:b:' + "(" * 5000 + '") }\n'),
    ("catalog-odd-aliases", "libs.versions.toml", '[versions]\nv = "1"\n[libraries]\na = "g:a:1"\n', '[versions]\n"v.w" = "2"\n[libraries]\n"a-b_c.d" = { module = "g:a", version.ref = "missing" }\nx = 4\ny = { group = 1 }\n'),
    ("catalog-ref-loop", "libs.versions.toml", '[versions]\nv = "1"\n', '[versions]\nv = { ref = "v" }\nw = { ref = "v" }\n[libraries]\na = { module = "g:a", version.ref = "w" }\n'),
    ("pom-garbage", "pom.xml", "<project/>", "<project><dependencies><dependency><version>${${${x}}}</version></dependency></dependencies>"),
    ("pom-billion-laughs", "pom.xml", "<project/>", '<!DOCTYPE p [<!ENTITY a "' + "x" * 100 + '"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;">]><project><v>&c;</v></project>'),
    ("pom-property-loop", "pom.xml", "<project/>", "<project><properties><a>${b}</a><b>${a}</b></properties><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>${a}</version></dependency></dependencies></project>"),
    ("wrapper-other-host", "gradle-wrapper.properties", "distributionUrl=https\\://services.gradle.org/x-8.0-bin.zip\n", "distributionUrl=https\\://evil.example/x-9.0-bin.zip\ndistributionSha256Sum=00\n"),
    ("wrapper-userinfo-host", "gradle-wrapper.properties", "distributionUrl=https\\://services.gradle.org/x.zip\n", "distributionUrl=https\\://services.gradle.org@evil.example/x.zip\ndistributionSha256Sum=00\n"),
]


@pytest.mark.parametrize(("path", "before", "after"), [pytest.param(p, b, a, id=i) for i, p, b, a in MANIFESTS])
def test_a_hostile_manifest_change_ends_in_a_reason_code(git_repo, path, before, after):
    line = Line(git_repo, {path: before})
    line.dev("hostile change", {path: after})
    stack = bounded(line.run)
    assert len(stack.picks) <= 1 and defined(stack)


def test_a_manifest_with_a_byte_order_mark_is_defined(git_repo):
    line = Line(git_repo, {"package.json": PKG})
    (git_repo.path / "package.json").write_bytes(b"\xef\xbb\xbf" + PKG.replace("^1.0.0", "^2.0.0").encode())
    git_repo.git("add", "-A")
    git_repo.git("commit", "-q", "-m", "bom")
    assert defined(bounded(line.run))


@pytest.mark.parametrize("body", ["garbage", "<html>502 Bad Gateway</html>", "<project><dependencyManagement><dependencies>" + "<dependency><scope>import</scope><type>pom</type></dependency>" * 50 + "</dependencies></dependencyManagement></project>"])
def test_a_bom_fetch_returning_garbage_does_not_end_in_an_undefined_error(git_repo, body):
    registry = FakeRegistry(NOW)
    registry.poms["org.springframework.boot", "spring-boot-dependencies", "3.0.0"] = body
    line = Line(git_repo, {"build.gradle": "dependencies { implementation platform('org.springframework.boot:spring-boot-dependencies:3.0.0') }\n"})
    line.dev("bump", {"build.gradle": "dependencies { implementation platform('org.springframework.boot:spring-boot-dependencies:3.0.1') }\n"})
    try:
        stack = bounded(lambda: line.run(registry))
    except DEFINED:
        return
    assert defined(stack)


# Dockerfiles -------------------------------------------------------------------------------------------------------------------------------

DOCKERFILES = [  # (id, text, [kind of every FROM])
    ("arg-loop", "ARG A=${B}\nARG B=${A}\nFROM ${A}\n", ["arg"]),
    ("arg-self", "ARG A=${A}\nFROM ${A}\n", ["arg"]),
    ("arg-default-nested", "ARG A=${B:-${C:-x}}\nFROM alpine:${A}\n", ["arg"]),
    ("arg-undefined", "FROM ${NOPE}\n", ["arg"]),
    ("heredoc-from", "RUN <<EOF\nFROM evil:1\nEOF\nFROM alpine:3.21\n", ["external"]),
    ("heredoc-dash-from", "COPY <<-EOT /x\n\tFROM evil:1\n\tEOT\nFROM alpine:3.21\n", ["external"]),
    ("heredoc-unterminated", "RUN <<EOF\nFROM evil:1\nFROM evil:2\n", []),
    ("heredoc-two-on-a-line", "RUN <<A cat <<B\nFROM x:1\nA\nFROM y:1\nB\nFROM alpine:3.21\n", ["external"]),
    ("continuation-from", "RUN echo a \\\n  FROM evil:1\nFROM alpine:3.21\n", ["external"]),
    ("continuation-comment-between", "RUN echo a \\\n# FROM evil:1\n  b\nFROM alpine:3.21\n", ["external"]),
    ("continuation-at-eof", "FROM alpine:3.21 \\", ["invalid"]),
    ("comment-from", "# FROM evil:1\n  # FROM evil:2\nFROM alpine:3.21\n", ["external"]),
    ("from-after-space-comment-text", "FROM alpine:3.21 # FROM evil:1\n", ["invalid"]),
    ("lowercase", "from alpine:3.21 as base\nfrom base\n", ["external", "stage"]),
    ("mixed-case-as", "FROM alpine:3.21 As Build\nFROM build\n", ["external", "stage"]),
    ("platform-variants", "FROM --platform=linux/amd64 alpine:3.21\nFROM --platform=$BUILDPLATFORM alpine:3.21\nFROM --platform=\nalpine:3.21\n", ["external", "external", "invalid"]),
    ("platform-injection", "FROM --platform=linux/amd64;rm -rf / alpine:3.21\n", ["invalid", "invalid"][:1]),
    ("escape-directive", "# escape=`\nFROM alpine:3.21 `\n  AS x\n", ["invalid"]),
    ("bom", "\ufeffFROM alpine:3.21\n", ["external"]),
    ("crlf", "FROM alpine:3.21\r\nRUN echo\r\nFROM alpine:3.20\r\n", ["external", "external"]),
    ("tab-separated", "FROM\talpine:3.21\n", ["external"]),
    ("uppercase-name", "FROM Alpine:3.21\n", ["invalid"]),
    ("shell-metachars", "FROM alpine:3.21;rm\nFROM `id`\nFROM $(id)\nFROM alpine:3.21&&id\n", ["invalid", "invalid", "arg", "invalid"]),
    ("digest-garbage", "FROM alpine:3.21@sha256:xyz\nFROM alpine@sha256:" + "a" * 63 + "\n", ["invalid", "invalid"]),
    ("registry-with-port-and-userinfo", "FROM user:pw@evil.example:5000/img:1\n", ["invalid"]),
    ("scratch", "FROM scratch\nFROM SCRATCH AS x\n", ["scratch", "scratch"]),
    ("very-long-line", "FROM " + "a" * 200000 + ":1\n", ["external"]),
    ("many-stages", "".join(f"FROM alpine:3.21 AS s{i}\n" for i in range(5000)), ["external"] * 5000),
    ("nul-bytes", "FROM alpine:3.21\u0000\n", ["invalid"]),
    ("empty", "", []),
]


@pytest.mark.parametrize(("text", "kinds"), [pytest.param(t, k, id=i) for i, t, k in DOCKERFILES])
def test_a_hostile_dockerfile_is_read_as_defined_stages(text, kinds):
    stages = bounded(lambda: image.parse(text))
    assert [s.kind for s in stages] == kinds
    assert all(s.ref is None or s.ref.name.islower() for s in stages)


# git -----------------------------------------------------------------------------------------------------------------------------------------


def test_a_forged_trailer_in_a_dev_message_names_no_stack_commit_that_was_not_picked(git_repo):
    forged = "(cherry picked from commit " + "d" * 40 + ")\nBackport-Bump: lodash 1 -> 9\nBackport-lane: image"
    line = Line(git_repo, {"package.json": PKG, "src/a.js": "a\n"})
    line.dev("bump\n\n" + forged, {"package.json": PKG.replace("^1.0.0", "^1.0.1")})
    stack = line.run()
    messages = Git(git_repo.path)("log", "--reverse", "--format=%B%x00", "release..HEAD").split("\0")
    landed = [p.stack_id for p in stack.picks if p.new_sha]
    assert landed and reconcile.stack_of(messages) == landed  # the ids the branch names are exactly the picks made


def test_a_forged_lane_line_in_a_dev_message_does_not_name_the_lane_of_the_stack_commit(git_repo):
    line = Line(git_repo, {"package.json": PKG})
    line.dev("bump\n\nBackport-lane: image\n\nmore text", {"package.json": PKG.replace("^1.0.0", "^1.0.1")})
    stack = line.run()
    message = Git(git_repo.path)("log", "-1", "--format=%B", stack.picks[0].new_sha)
    assert "Backport-lane: image" in message and "Backport-lane: image" not in state.trailers(message)
    assert "Backport-lane: deps" in state.trailers(message)


def test_a_non_utf8_commit_message_is_picked_or_refused_with_a_code(git_repo):
    line = Line(git_repo, {"package.json": PKG})
    (git_repo.path / "message").write_bytes(b"bump \xff\xfe caf\xe9\n\nbody \x80\n")
    (git_repo.path / "package.json").write_text(PKG.replace("^1.0.0", "^1.0.1"))
    git_repo.git("add", "package.json")
    git_repo.git("commit", "-q", "-F", "message")
    stack = bounded(line.run)
    assert defined(stack) and [p.code for p in stack.picks] == ["picked: full"]


@pytest.mark.skipif(sys.platform == "win32", reason="a path that is not UTF-8 cannot be created in a Windows work tree")
def test_a_non_utf8_path_in_a_dev_commit_is_defined(git_repo):
    line = Line(git_repo, {"package.json": PKG})
    name = b"caf\xe9/package.json"
    sha = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=git_repo.path, input=PKG.encode(), capture_output=True, check=True).stdout.decode().strip()
    subprocess.run(["git", "update-index", "--add", "--cacheinfo", f"100644,{sha},placeholder"], cwd=git_repo.path, check=True)
    index = subprocess.run(["git", "ls-files", "-s", "-z"], cwd=git_repo.path, capture_output=True, check=True).stdout.replace(b"placeholder", name)
    subprocess.run(["git", "update-index", "--index-info", "-z"], cwd=git_repo.path, input=index.replace(b"\t", b" ", 0), capture_output=True, check=False)
    git_repo.git("commit", "-q", "-m", "odd path")
    assert defined(bounded(line.run))


def test_a_dependency_file_in_a_directory_with_a_non_ascii_name_is_still_a_dependency_file(git_repo):
    line = Line(git_repo, {"m\u00f3dulo uno/package.json": PKG})
    line.dev("bump", {"m\u00f3dulo uno/package.json": PKG.replace("^1.0.0", "^1.0.1")})
    stack = bounded(line.run)
    assert [p.code for p in stack.picks] == ["picked: full"]  # not skipped as a path git printed in quotes


@pytest.mark.parametrize("separator", ["\u0085", "\u2028", "\u2029"])
def test_a_path_with_a_unicode_line_separator_is_one_path(git_repo, separator):
    path = f"mod{separator}ule/package.json"
    line = Line(git_repo, {path: PKG})
    line.dev("bump", {path: PKG.replace("^1.0.0", "^1.0.1")})
    stack = bounded(line.run)
    assert [(p.code, p.files) for p in stack.picks] == [("picked: full", [path])]


def test_a_symlink_among_the_dependency_files_is_never_followed_out_of_the_tree(git_repo, tmp_path):
    outside = tmp_path / "outside.json"
    outside.write_text(PKG)
    line = Line(git_repo, {"package.json": PKG})
    blob = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=git_repo.path, input=str(outside).encode(), capture_output=True, check=True).stdout.decode().strip()
    git_repo.git("update-index", "--add", "--cacheinfo", f"120000,{blob},requirements.txt")
    git_repo.git("commit", "-q", "-m", "link")
    stack = bounded(line.run)
    assert defined(stack) and outside.read_text() == PKG  # the target is untouched


def test_a_submodule_commit_is_defined_and_fetches_nothing(git_repo):
    line = Line(git_repo, {"package.json": PKG})
    git_repo.git("update-index", "--add", "--cacheinfo", f"160000,{'a' * 40},vendor/lib")
    git_repo.git("commit", "-q", "-m", "submodule")
    line.dev("bump", {"package.json": PKG.replace("^1.0.0", "^1.0.1"), ".gitmodules": '[submodule "vendor/lib"]\n\tpath = vendor/lib\n\turl = https://evil.example/x.git\n'})
    stack = bounded(line.run)
    assert defined(stack) and not (git_repo.path / "vendor" / "lib" / ".git").exists()


@pytest.mark.parametrize(("id_", "files", "landed", "never"), [
    ("github-only", {".github/workflows/ci.yml": "x: 1\n"}, [], ".github/"),
    ("github-package-json", {".github/package.json": '{"a": 1}\n'}, [], ".github/"),
    ("mixed", {"package.json": PKG.replace("^1.0.0", "^1.0.1"), ".github/workflows/ci.yml": "x: 2\n", ".github/dependabot.yml": "y: 1\n"}, ["picked: part"], ".github/"),
])
def test_a_candidate_touching_dot_github_never_lands_there(git_repo, id_, files, landed, never):
    line = Line(git_repo, {"package.json": PKG, ".github/package.json": "{}\n"})
    line.dev("ci", files)
    stack = bounded(line.run)
    assert [p.code for p in stack.picks] == landed
    assert not [f for f in Git(git_repo.path).lines("diff", "--name-only", "release", "HEAD") if f.startswith(never)]


def test_binary_files_in_a_candidate_and_a_binary_manifest_are_defined(git_repo):
    line = Line(git_repo, {"package.json": PKG, "logo.png": "x"})
    git_repo.commit("binary", {"package.json": PKG.replace("^1.0.0", "^1.0.1")})
    (git_repo.path / "logo.png").write_bytes(bytes(range(256)) * 40)
    (git_repo.path / "package.json").write_bytes(b"\x00\x01\xff" * 100)
    git_repo.git("add", "-A")
    git_repo.git("commit", "-q", "-m", "binary manifest")
    stack = bounded(line.run)
    assert defined(stack)


# GitHub data -------------------------------------------------------------------------------------------------------------------------------

MARKER = {"v": 3, "lane": "deps", "hash": "a" * 64, "level_key": "b" * 64, "key_parts": {"base_sha": "1" * 64, "fixable_ids": "2" * 64}, "base_sha": "c" * 40,
          "findings_source": "artifact", "level": "full", "level_since": "2026-12-14", "codes": [], "leftovers": [], "leftovers_more": 0, "fixable_ids": ["CVE-1"], "held": []}


def body(marker) -> str:
    return f"text\n\n<!-- sca-backport: {json.dumps(marker)} -->"


def marker_cases():
    good = json.dumps(MARKER)
    yield "good-control", body(MARKER), True
    yield "forged-in-the-middle", f"<!-- sca-backport: {good} -->\n\nlast line is text", False
    yield "forged-then-text-on-same-line", f"x <!-- sca-backport: {good} --> trailing", False
    yield "in-a-code-fence", f"```\n<!-- sca-backport: {good} -->\n```", False
    yield "truncated-json", f"x\n<!-- sca-backport: {good[:-20]} -->", False
    yield "truncated-comment", f"x\n<!-- sca-backport: {good}", False
    yield "two-markers-last-wins-or-none", f"<!-- sca-backport: {json.dumps({**MARKER, 'level': 'stopped'})} -->\n<!-- sca-backport: {good} -->", True
    yield "wrong-version", body({**MARKER, "v": 1}), False
    yield "old-version-2", body({**MARKER, "v": 2}), False
    yield "version-is-true", body({**MARKER, "v": True}), False
    yield "level-out-of-range", body({**MARKER, "level": "closing-only"}), False
    yield "level-is-bool", body({**MARKER, "level": False}), False
    yield "lane-unknown", body({**MARKER, "lane": "both"}), False
    yield "level-since-bad", body({**MARKER, "level_since": "2026-13-45"}), False
    yield "key-parts-short", body({**MARKER, "key_parts": {"base_sha": "1" * 12, "fixable_ids": "2" * 12}}), False
    yield "image-with-held", body({**MARKER, "lane": "image", "key_parts": {**MARKER["key_parts"], "base_digests": "3" * 64}}), False
    yield "extra-key", body({**MARKER, "extra": 1}), False
    yield "missing-key", body({k: v for k, v in MARKER.items() if k != "held"}), False
    yield "hash-not-hex", body({**MARKER, "hash": "z" * 64}), False
    yield "base-sha-short", body({**MARKER, "base_sha": "c" * 39}), False
    yield "ids-not-strings", body({**MARKER, "fixable_ids": [1, None, {"a": 1}]}), False
    yield "id-with-shell", body({**MARKER, "fixable_ids": ["CVE-1; rm -rf /", "$(id)"]}), False
    yield "unknown-code", body({**MARKER, "codes": ["definitely: not a code"]}), False
    yield "leftover-unknown-reason", body({**MARKER, "leftovers": [{"id": "CVE-1", "reason": "because"}]}), False
    yield "held-bad-date", body({**MARKER, "held": [{"sha": "d" * 40, "until": "2026-13-45"}]}), False
    yield "held-date-is-list", body({**MARKER, "held": [{"sha": "d" * 40, "until": ["2026-01-01"]}]}), False
    yield "oversize-ids", body({**MARKER, "fixable_ids": [f"CVE-2026-{i}" for i in range(200000)]}), False
    yield "oversize-codes", body({**MARKER, "codes": ["noop"] * 100000}), False
    yield "deep-json", f"x\n<!-- sca-backport: {'[' * 100000} -->", False
    yield "json-null-and-list", "x\n<!-- sca-backport: null -->", False
    yield "nan", f"x\n<!-- sca-backport: {good[:-1]}, \"level\": NaN}} -->", False
    yield "empty-and-none-body", "", False
    yield "whitespace-around", f"x\n\n<!-- sca-backport: {good} -->\n\n   \n", True


@pytest.mark.parametrize(("text", "valid"), [pytest.param(t, v, id=i) for i, t, v in marker_cases()])
def test_a_hostile_pr_body_gives_a_marker_or_none(text, valid):
    parsed = bounded(lambda: state.parse_marker(text))
    assert (parsed is not None) == valid
    assert state.parse_marker(None) is None


def test_a_pr_with_a_hostile_body_and_fields_is_still_a_pr():
    raw = {"number": 3, "state": "open", "body": "\u0000" * 10 + "<!-- sca-backport: {} -->", "labels": [{"name": "x"}], "head": {"ref": "a", "sha": None}, "merged_at": None}
    pr = state.pr_of(raw)
    assert pr.marker is None and pr.number == 3


def artifact(files: dict[str, str]) -> FakeGitHub:
    fake = FakeGitHub()
    fake.runs = [{"id": 7, "conclusion": "success", "updated_at": (NOW - timedelta(hours=1)).isoformat()}]
    fake.run_artifacts[7] = [{"name": "sca-report", "files": files}]
    return fake


def fetch(fake: FakeGitHub) -> findings.Findings:
    return findings.fetch(GitHub("t", fake), "example/repo", "sca-scan.yml", "sca-report", "development", timedelta(hours=48), NOW)


GOOD_REPORT = {"schema_version": 4, "targets": [], "versions": [{"ref": "1.2.3", "kind": "release", "status": "ok", "targets": [], "vulns": []}]}
REPORTS = [  # (id, report.json text): a report that is not usable is ``missing``, never an exception
    ("not-json", "{"),
    ("empty", ""),
    ("list", "[]"),
    ("null", "null"),
    ("schema-3", json.dumps({**GOOD_REPORT, "schema_version": 3})),
    ("schema-string", json.dumps({**GOOD_REPORT, "schema_version": "4"})),
    ("schema-true", json.dumps({**GOOD_REPORT, "schema_version": True})),
    ("no-versions", json.dumps({"schema_version": 4, "targets": []})),
    ("versions-is-string", json.dumps({"schema_version": 4, "targets": [], "versions": "x"})),
    ("version-is-int", json.dumps({"schema_version": 4, "targets": [], "versions": [3]})),
    ("version-without-keys", json.dumps({"schema_version": 4, "targets": [], "versions": [{"ref": "1.2.3"}]})),
    ("ref-is-list", json.dumps({"schema_version": 4, "targets": [], "versions": [{"ref": ["1"], "kind": "release", "status": "ok", "targets": [], "vulns": []}]})),
    ("vuln-without-keys", json.dumps({"schema_version": 4, "targets": [], "versions": [{"ref": "1.2.3", "kind": "release", "status": "ok", "targets": [], "vulns": [{"id": "CVE-1"}]}]})),
    ("targets-is-int", json.dumps({"schema_version": 4, "targets": 3, "versions": [{"ref": "1.2.3", "kind": "release", "status": "ok", "targets": [], "vulns": []}]})),
    ("deep", "[" * 100000),
    ("nan", '{"schema_version": 4, "x": NaN}'),
    ("duplicate-keys", '{"schema_version": 3, "schema_version": 4, "targets": [], "versions": []}'),
]


def usable(found: findings.Findings, line: str = "1.2") -> None:
    """What the job does next with the findings: ask for a line. It returns a value or None; it does not raise."""
    found.line(line)


def vuln_report(**over) -> str:
    vuln = {"id": "CVE-1", "pkg": "lodash", "class": "lang", "severity": "HIGH", "fixed": "1.2.0", "accepted": None, "upgrades": []}
    return json.dumps({"schema_version": 4, "targets": [], "versions": [{"ref": "1.2.3", "kind": "release", "status": "ok", "targets": [], "vulns": [{**vuln, **over}]}]})


REPORTS += [  # fields that parse but are not what the later steps read
    ("id-is-int", vuln_report(id=5)),
    ("pkg-is-list", vuln_report(pkg=["lodash"])),
    ("class-is-int", vuln_report(**{"class": 3})),
    ("fixed-is-int", vuln_report(fixed=5)),
    ("installed-is-string", vuln_report(installed="1.0.0")),
    ("installed-has-ints", vuln_report(installed=[1, 2])),
    ("upgrades-is-string", vuln_report(upgrades="x")),
    ("where-is-int", vuln_report(where=3)),
]
MUST_BE_MISSING = {"deep", "nan", "schema-3", "schema-string", "schema-true", "not-json", "empty", "list", "null", "no-versions", "versions-is-string", "version-is-int", "version-without-keys",
                   "ref-is-list", "vuln-without-keys", "targets-is-int", "id-is-int", "pkg-is-list", "class-is-int", "fixed-is-int", "installed-is-string", "installed-has-ints",
                   "upgrades-is-string", "where-is-int"}


@pytest.mark.parametrize(("name", "text"), [pytest.param(i, t, id=i) for i, t in REPORTS])
def test_a_hostile_report_is_missing_or_usable_never_an_exception(name, text):
    found = bounded(lambda: fetch(artifact({"report.json": text})))
    if name in MUST_BE_MISSING:
        assert found.state == findings.MISSING
    else:
        assert found.state in (findings.MISSING, findings.OK)
    bounded(lambda: usable(found))


def zip_with(report: bytes, damage) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("report.json", report)
    return damage(bytearray(buffer.getvalue()))


def corrupt_stream(data: bytearray) -> bytes:
    data[40:60] = b"\xff" * 20  # inside the compressed data
    return bytes(data)


def truncate_stream(data: bytearray) -> bytes:
    """The deflate stream ends early but the sizes in the headers stay."""
    return bytes(data[:60] + data[len(data) - 100 :])


def unknown_method(data: bytearray) -> bytes:
    for header, at in ((b"PK\x03\x04", 8), (b"PK\x01\x02", 10)):
        data[data.index(header) + at : data.index(header) + at + 2] = (99).to_bytes(2, "little")
    return bytes(data)


@pytest.mark.parametrize("damage", [corrupt_stream, truncate_stream, unknown_method], ids=["corrupt-stream", "truncated-stream", "unknown-compression"])
def test_a_damaged_zip_is_missing(damage):
    fake = artifact({"report.json": "{}"})
    original = fake.__call__
    body = zip_with(json.dumps({**GOOD_REPORT, "pad": "x" * 5000}).encode(), damage)

    def served(method, url, headers, body_):
        answer = original(method, url, headers, body_)
        return Response(200, body, {}) if answer.status == 200 and "signed" in url else answer

    assert findings.fetch(GitHub("t", served), "example/repo", "sca-scan.yml", "sca-report", "development", timedelta(hours=48), NOW).state == findings.MISSING


def test_the_report_artifact_that_is_not_a_zip_or_has_no_report_is_missing():
    for files in ({}, {"other.json": "{}"}, {"report.json/": "x"}):
        assert fetch(artifact(files)).state == findings.MISSING
    fake = artifact({"report.json": "{}"})
    original = fake.__call__

    def garbage(method, url, headers, body_):
        answer = original(method, url, headers, body_)
        return Response(200, b"PK\x03\x04 not a zip", {}) if answer.status == 200 and "signed" in url else answer

    assert findings.fetch(GitHub("t", garbage), "example/repo", "sca-scan.yml", "sca-report", "development", timedelta(hours=48), NOW).state == findings.MISSING


def test_an_oversize_report_is_refused_without_being_read_whole():
    padding = "A" * (70 * 1024 * 1024)
    text = json.dumps({**GOOD_REPORT, "padding": padding})
    assert fetch(artifact({"report.json": text})).state == findings.MISSING


def test_a_pagination_loop_ends_with_an_error():
    calls = []

    def loop(method, url, headers, body_):
        calls.append(url)
        if len(calls) > 5000:
            raise AssertionError("still paging after 5000 calls")
        return Response(200, b"[1]", {"link": f'<{url}>; rel="next"'})

    with pytest.raises(GitHubError):
        bounded(lambda: list(GitHub("t", loop).pages("repos/example/repo/pulls")))
    assert len(calls) <= 5000


def test_a_next_link_that_points_to_another_host_is_not_followed_with_the_token():
    seen = []

    def transport(method, url, headers, body_):
        seen.append((url, "Authorization" in headers))
        return Response(200, b"[1]", {"link": '<https://evil.example/steal>; rel="next"'}) if len(seen) == 1 else Response(200, b"[]")

    try:
        list(GitHub("t", transport).pages("repos/example/repo/pulls"))
    except GitHubError:
        pass
    assert not [u for u, auth in seen if auth and "evil.example" in u]


@pytest.mark.parametrize("status", [429, 403])
def test_a_rate_limit_storm_is_retried_a_bounded_number_of_times(status):
    sleeps = []
    fake = FakeGitHub()
    fake.inject("git/ref", *([(status, {"retry-after": "1", "x-ratelimit-remaining": "0"})] * 1000))
    gh = GitHub("t", fake, sleeps.append)
    with pytest.raises(GitHubError):
        gh.get("repos/example/repo/git/ref/heads/x")
    assert len(fake.calls) == 4 and len(sleeps) == 3


@pytest.mark.parametrize("headers", [{"retry-after": "soon"}, {"retry-after": "-5"}, {"retry-after": ""}, {"x-ratelimit-reset": "never"}, {"retry-after": "Mon, 99 Foo 2026 99:99:99 GMT"}])
def test_a_rate_limit_answer_with_hostile_headers_ends_in_a_defined_error(headers):
    fake = FakeGitHub()
    fake.inject("git/ref", *([(429, headers)] * 10))
    with pytest.raises(DEFINED):
        GitHub("t", fake, lambda s: None).get("repos/example/repo/git/ref/heads/x")


def test_other_403s_fail_at_once_and_a_non_json_error_body_is_the_message():
    fake = FakeGitHub()
    fake.inject("git/ref", 403)
    with pytest.raises(GitHubError) as error:
        GitHub("t", fake, lambda s: None).get("repos/example/repo/git/ref/heads/x")
    assert len(fake.calls) == 1 and error.value.status == 403
    html = lambda *a: Response(502, b"<html>" + b"x" * 100000)  # noqa: E731
    with pytest.raises(GitHubError):
        GitHub("t", html, lambda s: None).get("repos/example/repo/anything")


@pytest.mark.parametrize("answer", [b"<html>", b"[]", b"3", b'{"object": 4}', b'{"object": {"sha": null}}', b""])
def test_a_hostile_answer_for_a_ref_is_an_error_the_job_reports(answer):
    gh = GitHub("t", lambda *a: Response(200, answer))
    try:
        got = gh.get("repos/example/repo/git/ref/heads/x")["object"]["sha"]
    except (*DEFINED, TypeError, KeyError):
        return
    assert got is None or isinstance(got, str)


LINES = ["1.2$(touch pwned)", "1.2;touch pwned", "../../1.2", "1.2 && touch pwned", "1.2\nx", "`touch pwned`", "-1.2", "1.2/../..", "", "1." * 500, "*", "1.2\u0000", "$HOME", "1.2'--help"]


@pytest.mark.parametrize("line", [pytest.param(line, id=f"line-{n}") for n, line in enumerate(LINES)])
def test_a_line_name_with_shell_or_path_metacharacters_ends_with_a_code(tmp_path, monkeypatch, line):
    """The line reaches ref names, URLs and ``git`` arguments: nothing is interpreted, nothing is written but the output directory."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "w").mkdir()
    sim = Sim(tmp_path / "w")
    out = tmp_path / "out"
    code = bounded(lambda: cli.run_job(sim.args(line=line, output_dir=out), GitHub("t", sim.fake), NOW, sim.registry, lambda dest: gitrepo.clone(str(sim.origin.path), dest), sim.trivy,
                                       lambda ref, platform: image.Scanned(frozenset(), frozenset())))
    assert code in (0, 1)
    assert not (tmp_path / "pwned").exists() and {p.name for p in tmp_path.iterdir()} <= {"w", "out"}
    assert {m for m, _ in sim.fake.calls} == {"GET"}
    if (out / "backport.json").exists():
        assert all(isinstance(c, str) for c in json.loads((out / "backport.json").read_text())["codes"])


# registry ----------------------------------------------------------------------------------------------------------------------------------


def registry(answers, sleeps=None) -> Registry:
    def transport(method, url, headers, body_):
        answer = answers(url) if callable(answers) else answers[url]
        return answer if isinstance(answer, Response) else Response(200, answer if isinstance(answer, bytes) else json.dumps(answer).encode())

    return Registry(transport, (sleeps if sleeps is not None else []).append, lambda: NOW)


NPM_URL = "https://registry.npmjs.org/a"
PYPI_URL = "https://pypi.org/pypi/a/json"
REDIRECTS = ["http://registry.npmjs.org/a", "https://evil.example/a", "https://registry.npmjs.org.evil.example/a", "https://user@registry.npmjs.org/a", "https://registry.npmjs.org:8443/a",
             "file:///etc/passwd", "ftp://registry.npmjs.org/a", "//evil.example/a", "https://169.254.169.254/latest/meta-data", "https://localhost/a", ""]


@pytest.mark.parametrize("target", [pytest.param(t, id=f"to-{n}") for n, t in enumerate(REDIRECTS)])
def test_a_redirect_to_a_disallowed_place_is_refused(target):
    seen = []

    def answers(url):
        seen.append(url)
        return Response(302, b"", {"location": target})

    with pytest.raises(RegistryError):
        registry(answers).versions("npm", "a")
    assert seen == [NPM_URL]  # nothing else was asked


def test_a_redirect_loop_and_a_redirect_without_location_end_in_an_error():
    r = registry(lambda url: Response(302, b"", {"location": NPM_URL}))
    with pytest.raises((RegistryError, json.JSONDecodeError)):
        r.versions("npm", "a")
    with pytest.raises((RegistryError, ValueError)):
        registry(lambda url: Response(302, b"", {})).versions("npm", "a")


def test_a_redirect_to_another_allowed_host_loses_the_authorization_header():
    seen = []

    def transport(method, url, headers, body_):
        seen.append((url, dict(headers)))
        return Response(302, b"", {"location": "https://files.pythonhosted.org/x"}) if len(seen) == 1 else Response(200, b"{}")

    Registry(transport, lambda s: None, lambda: NOW).fetch("https://pypi.org/pypi/a/json", headers={"Authorization": "Bearer secret", "Accept": "x"})
    assert "Authorization" not in seen[1][1]


def test_an_oversize_registry_body_is_refused():
    big = b"x" * (registry_module.CAP + 1)
    with pytest.raises(RegistryError):
        registry({NPM_URL: Response(200, big)}).versions("npm", "a")


WRONG = [  # an answer that is not what the registry client reads: a defined error (``LookupError`` included), never another exception
    ("html", b"<html>maintenance</html>"),
    ("json-list", b"[]"),
    ("json-null", b"null"),
    ("json-string", b'"x"'),
    ("versions-is-list", b'{"versions": ["1.0.0"]}'),
    ("versions-is-null", b'{"versions": null}'),
    ("versions-not-objects", b'{"versions": {"1.0.0": 1}, "time": []}'),
    ("time-is-list", b'{"versions": {"1.0.0": {}}, "time": [1]}'),
    ("time-garbage", b'{"versions": {"1.0.0": {}}, "time": {"1.0.0": "yesterday"}}'),
    ("time-int", b'{"versions": {"1.0.0": {}}, "time": {"1.0.0": 5}}'),
    ("versions-unreadable", b'{"versions": {"not.a.version": {}, "": {}, "1.0.0-1-x-y-z": {}}}'),
    ("deep", b"[" * 100000),
    ("empty", b""),
]


@pytest.mark.parametrize("answer", [pytest.param(a, id=i) for i, a in WRONG])
def test_npm_answers_of_the_wrong_shape_end_in_a_defined_error(answer):
    r = registry({NPM_URL: answer})
    try:
        bounded(lambda: (r.versions("npm", "a"), r.release_age("npm", "a", "1.0.0")))
    except (RegistryError, LookupError):
        pass


@pytest.mark.parametrize("answer", [pytest.param(a, id=i) for i, a in WRONG + [
    ("releases-is-list", b'{"releases": []}'), ("files-is-string", b'{"releases": {"1.0": "x"}}'), ("upload-time-garbage", b'{"releases": {"1.0": [{"upload_time_iso_8601": "x"}]}}'),
    ("upload-time-missing", b'{"releases": {"1.0": [{}]}}'), ("upload-time-naive", b'{"releases": {"1.0": [{"upload_time_iso_8601": "2026-01-01T00:00:00"}]}}')]])
def test_pypi_answers_of_the_wrong_shape_end_in_a_defined_error(answer):
    r = registry({PYPI_URL: answer})
    try:
        bounded(lambda: (r.versions("pypi", "a"), r.release_age("pypi", "a", "1.0")))
    except (RegistryError, LookupError):
        pass


MAVEN_ANSWERS = [
    ("html", b"<html>"), ("empty", b""), ("no-versions", b"<metadata><versioning><lastUpdated>x</lastUpdated></versioning></metadata>"),
    ("bad-last-updated", b"<metadata><versioning><release>1</release><lastUpdated>20269999999999</lastUpdated><versions><version>1</version></versions></versioning></metadata>"),
    ("entities", b'<!DOCTYPE m [<!ENTITY a "' + b"x" * 1000 + b'">]><metadata><versioning><versions><version>&a;&a;</version></versions></versioning></metadata>'),
    ("deep", b"<a>" * 100000),
]


@pytest.mark.parametrize("answer", [pytest.param(a, id=i) for i, a in MAVEN_ANSWERS])
def test_maven_metadata_garbage_ends_in_a_defined_error(answer):
    r = registry({"https://repo1.maven.org/maven2/g/a/maven-metadata.xml": answer})
    try:
        bounded(lambda: r.versions("maven", "g:a"))
    except (RegistryError, LookupError):
        pass


def test_a_release_date_in_the_future_is_not_old_enough():
    future = (NOW + timedelta(days=400)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    r = registry({NPM_URL: {"versions": {"1.0.0": {}}, "time": {"1.0.0": future}}})
    age = r.release_age("npm", "a", "1.0.0")
    assert age < timedelta(days=3)  # a negative age: held by the minimum age, never treated as old
    assert age == NOW - (NOW + timedelta(days=400)) and isinstance(age, timedelta)


def test_a_wrong_content_type_with_a_valid_body_is_read_by_its_content():
    r = registry({NPM_URL: Response(200, json.dumps({"versions": {"1.0.0": {}}}).encode(), {"content-type": "text/html"})})
    assert r.versions("npm", "a") == ["1.0.0"]


def test_hostile_image_registry_answers_end_in_a_defined_error():
    digest = "sha256:" + "a" * 64
    for answer in (Response(200, b"<html>", {"docker-content-digest": digest}), Response(200, b"{}", {"docker-content-digest": "sha256:xyz"}), Response(200, b"{}", {}),
                   Response(200, b"x" * (registry_module.IMAGE_CAP + 1), {"docker-content-digest": digest}), Response(302, b"", {"location": "https://evil.example/x"}),
                   Response(401, b"", {"www-authenticate": 'Bearer realm="https://evil.example/token",service="x"'}), Response(401, b"", {"www-authenticate": "garbage"})):
        r = registry(lambda url, a=answer: a)
        try:
            bounded(lambda: r.digest("docker.io/library/alpine", "3.21"))
        except (*DEFINED, LookupError, registry_module.Denied):
            pass
