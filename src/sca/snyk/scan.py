"""``sca snyk run``: the Snyk scan of every version of ``plan.json``, one repo and version at a time.

Per version, the checkout and the JDK as the current (root) user, ``snyk test`` as the build user with a clean environment, then, after the
build user's processes, home and files are gone, snyk-to-html and ``sca import snyk`` as the current user on the Snyk JSON as data.
Per repo ``run.json`` and ``report.json``, per version ``snyk.json``, ``snyk.html`` and ``snyk.log`` under ``<out>/<repo name>/``.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic
from typing import Any

from sca import java
from sca.imports.snyk import convert
from sca.lib import format_time
from sca.lib.context import UsageError
from sca.merge.vulns import counts_of
from sca.toolchain import kinds
from sca.tools import cli as downloads

from . import tools as snyk_tools
from .hosts import GITHUB, Hosts
from .plan import COMMIT, HOST, REPO, SLOTS, display_name, safe_ref

IMAGE_JAVA = "21"  # the JDK of the job image: JAVA_HOME of the environment
SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
SECRETS = ("SNYK_TOKEN", "GPR_USERNAME", "GPR_PASSWORD")  # the variables of the job that reach the build
GRADLE_COVERAGE = 0.5  # sound Gradle scans see 0.84-0.98 of the engine packages, a broken one 0.19
BUDGET = "time budget"
PROC = "/proc"
TMPS = tuple(Path(p) for p in ("/tmp", "/var/tmp", "/dev/shm"))  # where the build user can leave files besides its home
STATUSES = ("planned", "no_base", "failed")


class Failed(Exception):
    """A version that is failed, with its reason."""


def tests_count(data: Any) -> int:
    """The number of Snyk tests: one per project of ``snyk test --all-projects``."""
    return len(data) if isinstance(data, list) else int(isinstance(data, dict) and "ok" in data)


def classify(rc: int, data: Any, stderr: str) -> tuple[str, str]:
    """(status, reason) of one ``snyk test``: exit 0 and 1 are results, others a failure whose reason is the first Snyk error (code and message
    as Snyk gives them)."""
    if rc in (0, 1):
        return "ok", ""
    items = data if isinstance(data, list) else [data]
    errors = [f"{p['code']} {p['error']}" if p.get("code") else str(p["error"]) for p in items if isinstance(p, dict) and "error" in p]
    reason = " ".join((errors[0] if errors else stderr).split())[:200]
    return "failed", reason or f"snyk exit code {rc}"


def coverage(data: Any, engine: int | None) -> str:
    """The reason a Gradle scan saw too few packages, else "". Gradle that cannot read a repository (GitHub Packages without credentials, Gradle 9)
    gives Snyk only the direct dependencies, and Snyk still exits 0 or 1; the engine count of the same commit shows it."""
    items = data if isinstance(data, list) else [data]
    counts = [p.get("dependencyCount") or 0 for p in items if isinstance(p, dict) and p.get("packageManager") in ("gradle", "maven")]
    if not counts or not engine or max(counts) >= GRADLE_COVERAGE * engine:
        return ""
    return f"incomplete dependency graph: snyk {max(counts)} of {engine} engine packages"


def combine(reports: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """One schema 4 report of the per-version reports of ``sca import snyk``: the versions side by side, their target ids made unique per version
    (``snyk:<safe ref>:<target file>``), the version counts computed again by the engine's own function."""
    targets: list[dict[str, Any]] = []
    versions: list[dict[str, Any]] = []
    for r in reports:
        (v,) = r["versions"]
        tag = "snyk:" + safe_ref(v["ref"]) + ":"
        ids = {t["id"]: tag + t["id"].removeprefix("snyk:") for t in r["targets"]}
        targets += [{**t, "id": ids[t["id"]]} for t in r["targets"]]
        vulns = [{**q, "where": sorted(ids[w] for w in q["where"])} for q in v["vulns"]]
        versions.append({**v, "targets": sorted(ids.values()), "vulns": vulns, "counts": counts_of(vulns)})
    return {**reports[0], "targets": targets, "versions": versions}


def run_json(repo: str, status: str, reason: str, versions: Sequence[Mapping[str, Any]], env: Mapping[str, str]) -> str:
    """The text of ``run.json``: the repo summary (``ok``: every version ok; ``failed``: with the failed refs; ``no_base``: nothing to scan),
    the test count over the versions and, per version, ``ref``, ``commit``, ``status``, ``reason`` and ``tests``. ``refresh``: the id of the
    refresh pipeline that started the job (``REFRESH_ID``), absent for the daily scan."""
    doc: dict[str, Any] = {"repo": repo, "status": status, "reason": reason, "tests": sum(v["tests"] for v in versions), "versions": versions}
    if refresh := env.get("REFRESH_ID"):
        doc["refresh"] = refresh
    return json.dumps(doc | {"finished_utc": format_time(datetime.now(UTC))})


def read_plan(path: Path) -> list[dict[str, Any]]:
    """The repos of ``plan.json``; a plan that is not as ``sca snyk plan`` writes it is a usage error (its values reach a command line)."""
    try:
        plan = json.loads(path.read_text(encoding="utf-8"))
        repos = plan["repos"]
        names = [display_name(r["repo"]) for r in repos]
        for r in repos:
            if not (REPO.fullmatch(r["repo"]) and HOST.fullmatch(r["host"]) and r["status"] in STATUSES and isinstance(r["reason"], str)):
                raise ValueError(f"bad repo {r['repo']}")
            for v in r["versions"]:
                if not (isinstance(v["ref"], str) and v["slot"] in SLOTS and isinstance(v["reason"], str) and v["status"] in STATUSES[:2]):
                    raise ValueError(f"bad version of {r['repo']}")
                if not (v["status"] == "no_base" or COMMIT.fullmatch(v["commit"])) or not (v["engine_packages"] is None or isinstance(v["engine_packages"], int)):
                    raise ValueError(f"bad version of {r['repo']}")
        if len(names) != len(set(names)):
            raise ValueError("two repos with the same name")
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise UsageError(f"bad plan {path}: {type(error).__name__} {error}"[:300]) from error
    return repos


def lookup_user(name: str) -> tuple[int, int, str]:
    """``(uid, gid, home)`` of the user ``name``."""
    import pwd

    try:
        entry = pwd.getpwnam(name)
    except KeyError:
        raise UsageError(f"--build-user: no user {name}") from None
    home = Path(entry.pw_dir)
    if not home.is_dir() or home.resolve().parent == home.resolve() or home.stat().st_uid != entry.pw_uid:  # cleanup wipes it as root
        raise UsageError(f"--build-user: the home {home} of {name} is not a directory of its own")
    return entry.pw_uid, entry.pw_gid, entry.pw_dir


def launch(command: Sequence[str], cwd: Path, timeout: float) -> tuple[int, str, str]:
    """``(exit code, stdout, stderr)`` of ``command``; after ``timeout`` seconds its process group is killed and ``TimeoutExpired`` raised, with
    what was written so far. The output goes to files, not pipes: a descendant that keeps them open (a Gradle daemon) does not hold the exit.
    The process group is killed after the exit too."""
    with tempfile.TemporaryFile(dir=cwd.parent) as out, tempfile.TemporaryFile(dir=cwd.parent) as err, subprocess.Popen(command, cwd=cwd, stdout=out, stderr=err, start_new_session=True) as process:
        expired = False
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            expired = True
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()
        texts = [f.seek(0) or f.read().decode("utf-8", "replace") for f in (out, err)]
    if expired:
        raise subprocess.TimeoutExpired(command, timeout, *texts)
    return process.returncode, *texts


def zombie(pid: str) -> bool:
    return Path(f"{PROC}/{pid}/stat").read_text(encoding="utf-8", errors="replace").rpartition(")")[2].split()[0] == "Z"


def processes_of(uid: int) -> list[int]:
    """The live processes of ``uid`` (a zombie cannot be killed, its parent has to reap it)."""
    found = []
    for pid in os.listdir(PROC):
        with contextlib.suppress(FileNotFoundError, ProcessLookupError):  # gone since the listing
            if pid.isdigit() and os.stat(f"{PROC}/{pid}").st_uid == uid and not zombie(pid):
                found.append(int(pid))
    return found


def wipe(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path, ignore_errors=True)
    else:
        path.unlink(missing_ok=True)


@dataclass
class Job:
    tools: Path
    out: Path
    work: Path
    hosts: Hosts
    env: Mapping[str, str]
    system: str
    version_timeout: float  # seconds
    deadline_at: float  # monotonic
    user: tuple[str, int, int, str] | None = None  # the build user: name, uid, gid, home

    def home(self) -> str:
        return self.user[3] if self.user else self.env.get("HOME") or str(Path.home())

    def own(self, tree: Path) -> None:
        """The tree to the build user."""
        if self.user:
            _, uid, gid, _ = self.user
            for root, dirs, files in os.walk(tree):
                for name in [root, *(os.path.join(root, n) for n in dirs + files)]:
                    os.lchown(name, uid, gid)

    def cleanup(self, tree: Path) -> None:
        """Rule H3: the processes of the build user killed, its home and its files in the temporary directories wiped, the tree removed. Without a build user
        (local use) only the tree."""
        if self.user:
            _, uid, _, home = self.user
            for _ in range(20):
                if not (pids := processes_of(uid)):
                    break
                for pid in pids:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                time.sleep(0.1)
            else:
                raise Failed("cleanup: processes of the build user survive")
            for parent in (Path(home), *TMPS):
                for entry in parent.iterdir() if parent.is_dir() else ():
                    if parent == Path(home) or entry.lstat().st_uid == uid:
                        wipe(entry)
        shutil.rmtree(tree, ignore_errors=True)

    def java_home(self, tree: Path) -> str | None:
        """The JDK to run Gradle on, chosen as ``sca java`` does from the wrapper of the checkout: the Temurin of that version in the tools
        dir (checked against the checksum of the Adoptium API). No wrapper, no JDK that fits, or the image's: the JAVA_HOME of the job."""
        try:
            version = str(java.choose(java.gradle_version(tree), [int(j) for j in kinds.GRADLE_JDKS]))
        except ValueError:
            version = IMAGE_JAVA
        if version == IMAGE_JAVA:
            return self.env.get("JAVA_HOME")
        home = self.tools / f"jdk-{version}"
        if not home.exists():
            signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(subprocess.TimeoutExpired("jdk", 0)))
            signal.setitimer(signal.ITIMER_REAL, max(1, self.remaining()))  # a download that outlives the deadline
            try:
                kinds.java(version, self.system, home, self.tools / downloads.DOWNLOADS)
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
        return str(home)

    def command(self, java_home: str | None) -> list[str]:
        """``snyk test`` as the build user in an empty environment with only what the build needs (rules H0, H2)."""
        path = [*([f"{java_home}/bin"] if java_home else []), str(self.tools / downloads.BIN), SYSTEM_PATH]
        env = {"PATH": ":".join(path), "HOME": self.home(), "SNYK_DISABLE_ANALYTICS": "1", **({"JAVA_HOME": java_home} if java_home else {})}
        env |= {name: self.env[name] for name in SECRETS if self.env.get(name)}
        return [*(["runuser", "-u", self.user[0], "--"] if self.user else []), "env", "-i", *(f"{k}={v}" for k, v in env.items()), str(self.tools / downloads.BIN / "snyk"), "test", "--all-projects", "--json"]

    def html(self, folder: Path) -> None:
        """``snyk.html`` of ``snyk.json`` with snyk-to-html (the pinned Node.js, a clean environment); a failure fails the version."""
        env = {"PATH": f"{self.tools / downloads.BIN}:{SYSTEM_PATH}", "HOME": self.env.get("HOME") or str(Path.home())}
        command = [str(self.tools / downloads.BIN / "node"), str(self.tools / snyk_tools.CLI), "-i", str(folder / "snyk.json"), "-o", str(folder / "snyk.html")]
        if (p := subprocess.run(command, env=env, text=True, capture_output=True, check=False)).returncode:
            raise Failed(f"snyk-to-html: {(p.stderr or p.stdout).strip()[-150:]}")

    def remaining(self) -> float:
        return self.deadline_at - monotonic()


def write_log(folder: Path, text: str | bytes | None, env: Mapping[str, str]) -> None:
    """``snyk.log``: the stderr of Snyk with the values of the job's secrets masked."""
    log = text.decode("utf-8", "replace") if isinstance(text, bytes) else text or ""
    for name in SECRETS:
        if env.get(name):
            log = log.replace(env[name], "***")
    (folder / "snyk.log").write_text(log, encoding="utf-8")


def scan_version(job: Job, repo: str, host: str, v: Mapping[str, Any], folder: Path, tree: Path) -> tuple[str, str, int, dict[str, Any] | None]:
    """Scan one version; ``(status, reason, tests, report)``. A Gradle graph much smaller than the engine's packages fails the version
    (``coverage``). Never raises."""
    status, reason, tests = "failed", "", 0
    try:
        if (limit := min(job.version_timeout, job.remaining())) <= 0:
            raise Failed(BUDGET)
        folder.mkdir(parents=True, exist_ok=True)
        try:
            try:
                job.hosts.checkout(host, repo, v["commit"], tree, max(1, job.remaining()))
                command = job.command(job.java_home(tree))
            except subprocess.TimeoutExpired:
                raise Failed(BUDGET) from None  # the checkout or the JDK download outlived the deadline
            job.own(tree)
            try:
                rc, out, err = launch(command, tree, limit)
            except subprocess.TimeoutExpired as expired:
                write_log(folder, expired.stderr, job.env)  # a hung build stays diagnosable
                raise Failed("timeout" if limit == job.version_timeout else BUDGET) from None
        finally:
            job.cleanup(tree)
        (folder / "snyk.json").write_text(out, encoding="utf-8")
        write_log(folder, err, job.env)
        try:
            data = json.loads(out)
        except ValueError:
            data = None
        status, reason = classify(rc, data, err)
        if status == "ok":
            tests = tests_count(data)
            if reason := coverage(data, v["engine_packages"]):
                status = "failed"
        if status == "ok":
            job.html(folder)
            return "ok", "", tests, convert(data, repo, v["ref"], v["commit"], host=host)
    except Failed as error:
        reason = str(error)
    except Exception as error:  # one version never stops the others
        reason = f"{type(error).__name__}: {error}"[:200]
    return "failed", reason, tests, None


def scan_repo(job: Job, entry: Mapping[str, Any]) -> str:
    """Scan one repo (every planned version, each alone), write its folder under ``out`` and return the repo status (never raises). A repo that
    is not ``planned`` gets its plan status and reason and no versions."""
    name = display_name(entry["repo"])
    folder = job.out / name
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "report.json").unlink(missing_ok=True)
    status, reason = entry["status"], entry["reason"]
    runs: list[dict[str, Any]] = []
    reports: list[dict[str, Any]] = []
    if status == "planned":
        try:
            for v in entry["versions"]:
                run = {"ref": v["ref"], "commit": v["commit"], "status": v["status"], "tests": 0, "reason": v["reason"]}
                if v["status"] == "planned":
                    run["status"], run["reason"], run["tests"], report = scan_version(job, entry["repo"], entry["host"], v, folder / safe_ref(v["ref"]), job.work / name / safe_ref(v["ref"]))
                    if report:
                        reports.append(report)
                runs.append(run)
            status, reason = "ok", ""
            if not runs:
                status, reason = "no_base", "no version to scan in the latest engine report"
            elif all(r["reason"] == BUDGET for r in runs):
                status, reason = "failed", BUDGET
            elif bad := [r["ref"] for r in runs if r["status"] != "ok"]:
                status, reason = "failed", ", ".join(bad)
        except Exception as error:  # one repo never stops the others
            status, reason = "failed", f"{type(error).__name__}: {error}"[:200]
    if reports:
        (folder / "report.json").write_text(json.dumps(combine(reports)), encoding="utf-8")
    (folder / "run.json").write_text(run_json(entry["repo"], status, reason, runs, job.env), encoding="utf-8")
    return status


def run(args: Any, env: Mapping[str, str], hosts: Hosts) -> int:
    os.umask(0o022)  # the files of the tools, the checkouts and the output are not group or world writable, whatever the runner's umask
    repos = read_plan(args.plan)
    system = downloads.current_platform()
    user = None
    if args.build_user:
        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            raise UsageError("--build-user needs root")
        user = (args.build_user, *lookup_user(args.build_user))
    if any(r["status"] == "planned" for r in repos) and not env.get("SNYK_TOKEN"):
        raise UsageError("SNYK_TOKEN is not set")
    hosts.require({r["host"] for r in repos if r["status"] == "planned" and r["host"] != GITHUB})  # the archives of GitLab; GitHub is anonymous
    args.out.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="sca-snyk-"))
    work.chmod(0o711)  # the build user passes through to its tree
    job = Job(args.tools.resolve(), args.out, work, hosts, env, system, args.version_timeout * 60, monotonic() + args.deadline * 60, user)
    broken: list[str] = []
    try:
        for entry in repos:
            if entry["status"] == "planned" and not broken:
                broken = [*snyk_tools.verify(job.tools, system), *snyk_tools.writable(job.tools)]  # rule H4: before each repo
                if broken:
                    print(f"error: tool integrity: {', '.join(broken)} (not the pinned binary, or writable by others); the remaining repos are failed", file=sys.stderr)
            if broken and entry["status"] == "planned":
                entry = {**entry, "status": "failed", "reason": "tool integrity", "versions": []}
            print(f"{entry['repo']}: {scan_repo(job, entry)}")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return 3 if broken else 0
