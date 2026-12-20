import subprocess

import pytest

from sca.backport import bundle, picks
from sca.backport.publish import PublishGit
from sca.backport.verify import InfraError, Refusal

A, B, C = "a" * 40, "b" * 40, "c" * 40
HEAD = f"{B} refs/heads/{picks.BRANCH}\n"


def write(tmp_path, data):
    path = tmp_path / "x.bundle"
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    return path


@pytest.mark.parametrize(("text", "needs", "refs"), [
    (f"# v2 git bundle\n-{A} base\n{HEAD}\nPACK", [A], [f"refs/heads/{picks.BRANCH}"]),
    (f"# v2 git bundle\n-{A}\n-{C} another\n{HEAD}\n", [A, C], [f"refs/heads/{picks.BRANCH}"]),
    (f"# v3 git bundle\n@object-format=sha1\n-{A} base\n{HEAD}\n", [A], [f"refs/heads/{picks.BRANCH}"]),
    (f"# v2 git bundle\n{HEAD}{C} refs/heads/other\n\n", [], [f"refs/heads/{picks.BRANCH}", "refs/heads/other"]),
])
def test_the_header_lists_prerequisites_and_refs(tmp_path, text, needs, refs):
    assert bundle.header(write(tmp_path, text)) == (needs, refs)


@pytest.mark.parametrize("data", [
    f"# v3 git bundle\n@object-format=sha256\n-{'a' * 64} base\n{'b' * 64} refs/heads/x\n\n",  # sha256
    f"# v3 git bundle\n@filter=blob:none\n{HEAD}\n",  # another capability
    f"# v2 git bundle\n@object-format=sha1\n{HEAD}\n",  # a capability in v2
    f"# v2 git bundle\n-{A} base\n{HEAD}",  # truncated: no blank line
    "",
    "# v2 git bundle\n",
    "# v4 git bundle\n\n",
    "garbage\n\nmore",
    b"PACK\x00\x01\x02" * 100,
    f"# v2 git bundle\n-{A[:39]} short\n{HEAD}\n",
    f"# v2 git bundle\n-{A}x\n{HEAD}\n",
    f"# v2 git bundle\n{B}refs/heads/x\n\n",
    f"# v2 git bundle\n{B} \n\n",
])
def test_a_header_that_is_not_a_sha1_v2_or_v3_bundle_is_refused(tmp_path, data):
    with pytest.raises(Refusal) as error:
        bundle.header(write(tmp_path, data))
    assert error.value.rule == "bundle-format"


def test_an_oversize_header_is_refused_without_reading_it_all(tmp_path):
    path = write(tmp_path, f"# v2 git bundle\n{HEAD}" + "-" + A + " x" * 40000 + "\n\n")
    with pytest.raises(Refusal, match="64 KiB") as error:
        bundle.header(path)
    assert error.value.rule == "bundle-format"


def test_a_bundle_over_the_size_cap_is_refused_before_it_is_read(tmp_path, monkeypatch):
    """The size alone refuses (garbage content: a read would refuse it as no bundle); the cap is the named constant."""
    path = write(tmp_path, "garbage\n\nmore")
    monkeypatch.setattr(bundle, "MAX_BYTES", path.stat().st_size - 1)
    with pytest.raises(Refusal, match="bytes, at most") as error:
        bundle.header(path)
    assert error.value.rule == "bundle-format"


def make(git_repo, tmp_path, prereq=None):
    """A repo with base and two commits on the work branch; the bundle of ``base..work`` and a scratch clone with Base only."""
    base = git_repo.commit("base", {"a": "1"})
    git_repo.branch(picks.BRANCH)
    git_repo.commit("one", {"a": "2"})
    tip = git_repo.commit("two", {"a": "3"})
    path = tmp_path / "stack.bundle"
    git_repo.git("bundle", "create", str(path), picks.BRANCH, f"^{prereq or base}")
    return base, tip, path


def scratch(git_repo, tmp_path, base):
    git_repo.git("update-ref", "refs/heads/main", base)
    (tmp_path / "scratch").mkdir()
    g = PublishGit(tmp_path / "scratch", protected=())
    g.raw("init", "-q")
    g.raw("fetch", "-q", str(git_repo.path), "refs/heads/main", allow="file")  # Base only
    return g


def test_unpack_fetches_the_one_head_and_returns_its_tip(git_repo, tmp_path):
    base, tip, path = make(git_repo, tmp_path)
    g = scratch(git_repo, tmp_path, base)
    assert bundle.unpack(g, path, base) == tip and g("rev-parse", "refs/sca-verify/stack") == tip


def test_a_prerequisite_other_than_base_is_refused(git_repo, tmp_path):
    base, tip, path = make(git_repo, tmp_path, prereq="HEAD~1")
    with pytest.raises(Refusal) as error:
        bundle.unpack(scratch(git_repo, tmp_path, base), path, base)
    assert error.value.rule == "prerequisite"


def test_no_prerequisite_and_two_prerequisites_are_refused(git_repo, tmp_path):
    base, tip, _ = make(git_repo, tmp_path)
    root, two = tmp_path / "root.bundle", tmp_path / "two.bundle"
    git_repo.git("bundle", "create", str(root), picks.BRANCH)
    git_repo.git("branch", "other", "HEAD~1")
    git_repo.git("bundle", "create", str(two), picks.BRANCH, f"^{base}", "^other")
    g = scratch(git_repo, tmp_path, base)
    for path in (root, two):
        with pytest.raises(Refusal) as error:
            bundle.unpack(g, path, base)
        assert error.value.rule == "prerequisite"


def test_two_heads_or_a_head_of_another_name_are_refused(git_repo, tmp_path):
    base, tip, _ = make(git_repo, tmp_path)
    git_repo.git("branch", "other")
    two, wrong = tmp_path / "two.bundle", tmp_path / "wrong.bundle"
    git_repo.git("bundle", "create", str(two), picks.BRANCH, "other", f"^{base}")
    git_repo.git("bundle", "create", str(wrong), "other", f"^{base}")
    g = scratch(git_repo, tmp_path, base)
    for path in (two, wrong):
        with pytest.raises(Refusal) as error:
            bundle.unpack(g, path, base)
        assert error.value.rule == "bundle-heads"


def test_missing_objects_are_an_infrastructure_error_not_a_refusal(git_repo, tmp_path):
    base, tip, path = make(git_repo, tmp_path)
    empty = tmp_path / "empty"
    empty.mkdir()
    PublishGit(empty, protected=()).raw("init", "-q")
    with pytest.raises(InfraError, match="missing"):  # Base absent in the scratch clone
        bundle.unpack(PublishGit(empty, protected=()), path, base)
    g = scratch(git_repo, tmp_path, base)
    cut = tmp_path / "cut.bundle"
    data = path.read_bytes()
    cut.write_bytes(data[:data.index(b"PACK") + 40])  # the pack is cut short
    with pytest.raises(InfraError, match="fetch failed"):
        bundle.unpack(g, cut, base)


def test_a_malformed_object_in_the_pack_is_refused_before_the_fetch(git_repo, tmp_path):
    """A tree with a ``.git`` entry: git 2.39 fetches it from a bundle even with ``transfer.fsckObjects``; the strict check refuses it."""
    base = git_repo.commit("base", {"a": "1"})
    def hashed(*args: str, data: bytes) -> str:
        return subprocess.run(["git", "hash-object", "-w", "--stdin", *args], cwd=git_repo.path, input=data, capture_output=True, check=True).stdout.decode().strip()

    tree = hashed("-t", "tree", "--literally", data=b"100644 .git\0" + bytes.fromhex(hashed(data=b"a\n")))
    git_repo.git("update-ref", f"refs/heads/{picks.BRANCH}", git_repo.git("commit-tree", tree, "-p", base, "-m", "evil"))
    path = tmp_path / "evil.bundle"
    git_repo.git("bundle", "create", str(path), picks.BRANCH, f"^{base}")
    g = scratch(git_repo, tmp_path, base)
    with pytest.raises(Refusal) as error:
        bundle.unpack(g, path, base)
    assert error.value.rule == "bundle-format" and "hasDotgit" in error.value.detail
    assert g.raw("cat-file", "-e", tree, check=False).returncode and g.raw("rev-parse", "--verify", "-q", "refs/sca-verify/stack", check=False).returncode


def test_base_and_dev_come_from_origin_before_the_bundle(git_repo, tmp_path):
    """``have`` fetches a missing commit from origin by sha; ``unpack`` with a ``dev_sha`` the clone lacks is an infrastructure error."""
    base, tip, path = make(git_repo, tmp_path)
    git_repo.git("checkout", "-q", "-b", "dev", base)
    dev = git_repo.commit("dev", {"b": "1"})
    g = scratch(git_repo, tmp_path, base)
    with pytest.raises(InfraError, match="dev .* is missing"):
        bundle.unpack(g, path, base, dev_sha=dev)
    g.raw("remote", "add", "origin", str(git_repo.path))
    g.have(base, dev)
    assert bundle.unpack(g, path, base, dev_sha=dev) == tip
    with pytest.raises(InfraError, match="not in origin"):
        g.have("e" * 40)
