"""The image lane (7): FROM grammar, targets, rewrite, leftovers, the digest trigger and the accounting of OS ids."""

import base64
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fakes import FakeRegistry

from sca.backport import image
from sca.backport.account import account
from sca.backport.findings import Record, line_findings
from sca.backport.forge.ghapi import Response
from sca.backport.gitrepo import Git
from sca.backport.registry import Denied, Registry, RegistryError, Truncated

NOW = datetime(2026, 12, 14, 12, tzinfo=UTC)
D1, D2, D3 = ("sha256:" + c * 64 for c in "abc")


def froms(text):
    return [(s.kind, s.ref.key if s.ref else None, s.ref.digest if s.ref else None, s.alias) for s in image.parse(text)]


GRAMMAR = [  # (Dockerfile, [(kind, name:tag, digest, alias)])
    ("FROM node:20", [("external", "docker.io/library/node:20", None, None)]),
    ("from node:20 as build", [("external", "docker.io/library/node:20", None, "build")]),
    ("FROM --platform=linux/amd64 eclipse-temurin:21-jre", [("external", "docker.io/library/eclipse-temurin:21-jre", None, None)]),
    ("FROM --platform=$BUILDPLATFORM alpine:3.21.4 AS b", [("external", "docker.io/library/alpine:3.21.4", None, "b")]),
    (f"FROM ghcr.io/epam/base:1.2@{D1}", [("external", "ghcr.io/epam/base:1.2", D1, None)]),
    (f"FROM node@{D1}", [("external", "docker.io/library/node:None", D1, None)]),
    ("FROM node", [("external", "docker.io/library/node:None", None, None)]),
    ("FROM scratch", [("scratch", None, None, None)]),
    ("FROM registry.example.com:5000/team/img:1.0", [("external", "registry.example.com:5000/team/img:1.0", None, None)]),
    ("FROM myuser/app:2", [("external", "docker.io/myuser/app:2", None, None)]),
    ("ARG BASE=node:20\nFROM ${BASE}", [("arg", "docker.io/library/node:20", None, None)]),
    ("FROM node:20 AS build\nFROM build AS test\nFROM alpine:3.21.4", [("external", "docker.io/library/node:20", None, "build"), ("stage", None, None, "test"),
                                                                       ("external", "docker.io/library/alpine:3.21.4", None, None)]),
    ("FROM Node:20", [("invalid", None, None, None)]),
    ("FROM node:20 AS", [("invalid", None, None, None)]),
    ("FROM node:20 \\\n  AS x", [("invalid", None, None, None)]),
    ("# FROM node:1\nRUN echo FROM x\n  FROM node:20  \r\n", [("external", "docker.io/library/node:20", None, None)]),
]


@pytest.mark.parametrize("text,expected", GRAMMAR)
def test_from_grammar(text, expected):
    assert froms(text) == expected


def test_arg_substitution_forms_and_unresolved_variables():
    args = {"V": "3", "E": ""}
    assert image.substitute("a:$V", args) == "a:3" and image.substitute("a:${V}", args) == "a:3"
    assert image.substitute("a:${E:-x}", args) == "a:x" and image.substitute("a:${E-x}", args) == "a:"
    assert image.substitute("a:${V:+y}", args) == "a:y" and image.substitute("a:${N:-z}", args) == "a:z"
    assert image.substitute("a:$N", args) is None


@pytest.mark.parametrize("tag,tags,new", [
    ("3.21.4-alpine", ["3.21.4-alpine", "3.21.5-alpine", "3.21.9", "3.22.0-alpine", "3.21.7-slim", "3.21.6-alpine"], "3.21.6-alpine"),
    ("3.21.4", ["3.21.5-alpine", "3.21.5", "3.20.9", "4.0.0"], "3.21.5"),
    ("3.21.4", ["3.21.4"], "3.21.4"),
    ("20", ["20.1.2", "21"], "20"),  # not a patch tag: digest only
    ("20.11", ["20.11.5"], "20.11"),
    ("bookworm", ["3.1.1"], "bookworm"),
    ("1.2.3.4", ["1.2.3.5", "1.2.4"], "1.2.3.4"),  # a fourth component is not the patch rule
    ("3.21.9", ["3.21.10", "3.21.9"], "3.21.10"),  # numeric, not textual order
])
def test_patch_tag_rule_is_same_minor_with_an_equal_suffix_and_everything_else_is_digest_only(tag, tags, new):
    assert image.newest_patch(tag, tags) == new


def repo(git_repo, files):
    """Commit ``files`` byte for byte (a text-mode write would translate line ends)."""
    for name, content in files.items():
        target = git_repo.path / name
        if content is None:
            target.unlink()
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content if isinstance(content, bytes) else content.encode())
    git_repo.git("add", "-A")
    git_repo.git("commit", "-q", "-m", "base")
    return Git(git_repo.path, protected=()), git_repo.git("rev-parse", "HEAD")


def os_rec(id_, images=(), fixed="1.1", cls="os"):
    return Record(id_, "libssl", cls, "HIGH", False, bool(fixed), fixed, images=tuple(images))


def scanned(ids=(), packages=("libssl",)):
    return image.Scanned(frozenset(ids), frozenset(packages))


def no_scan(ref, platform=None):
    return scanned()


def test_tag_only_gets_the_digest_pinned_tag_unchanged_and_other_lines_stay_byte_equal(git_repo):
    other = b"# base\r\nARG X=1\nRUN echo FROM \xe9 \\\n  a\r\nCOPY . /app\nENTRYPOINT [\"x\"]"
    text = b"ARG V=1\r\nFROM node:20 AS build\r\n" + other + b"\r\nFROM --platform=linux/arm64 alpine:3.21 \r\nCOPY --from=build /a /b\r\n"
    git, base = repo(git_repo, {"Dockerfile": text})
    lane = image.run(git, base, {"app": D3}, [os_rec("CVE-1")], _reg(), no_scan)
    new = (git_repo.path / "Dockerfile").read_bytes()
    assert f"FROM node:20@{D1} AS build\r\n".encode() in new and f"FROM --platform=linux/arm64 alpine:3.21@{D2} \r\n".encode() in new
    assert new.replace(f"@{D1}".encode(), b"").replace(f"@{D2}".encode(), b"") == text  # nothing but the two tokens changed, an invalid UTF-8 byte included
    assert [c.stack_ids for c in lane.commits] == [[f"Dockerfile@{D1}", f"Dockerfile@{D2}"]]
    msg = git_repo.git("log", "-1", "--format=%B")
    assert f"Backport-Image: Dockerfile@{D1}\nBackport-Image: Dockerfile@{D2}\nBackport-lane: image" in msg
    assert git_repo.git("diff", "--name-only", "HEAD~1") == "Dockerfile"


def test_an_image_shared_by_two_from_lines_appears_once_in_the_commit_stack_and_trailers(git_repo):
    git, base = repo(git_repo, {"Dockerfile": "FROM node:20 AS build\nRUN true\nFROM node:20\nCOPY --from=build /a /b\n"})
    lane = image.run(git, base, {"app": D3}, [os_rec("CVE-1")], _reg(), no_scan)
    assert [c.stack_ids for c in lane.commits] == [[f"Dockerfile@{D1}"]]
    assert git_repo.git("log", "-1", "--format=%B").count("Backport-Image:") == 1


def _reg():
    r = FakeRegistry(NOW)
    r.digests.update({("docker.io/library/node", "20"): D1, ("docker.io/library/alpine", "3.21"): D2})
    return r


def test_a_digest_pinned_from_gets_the_current_digest_of_the_same_tag_and_a_patch_tag_moves_with_it(git_repo):
    git, base = repo(git_repo, {"Dockerfile": f"FROM alpine:3.21.4-alpine@{D1}\nRUN true\n"})
    r = FakeRegistry(NOW)
    r.tags["docker.io/library/alpine"] = ["3.21.4-alpine", "3.21.5-alpine", "3.22.0-alpine"]
    r.digests["docker.io/library/alpine", "3.21.5-alpine"] = D2
    lane = image.run(git, base, {"app": D3}, [os_rec("CVE-1")], r, no_scan)
    assert (git_repo.path / "Dockerfile").read_bytes().decode() == f"FROM alpine:3.21.5-alpine@{D2}\nRUN true\n"
    assert lane.commits[0].stack_ids == [f"Dockerfile@{D2}"]


def test_a_digest_pin_that_already_matches_changes_nothing_and_its_ids_are_no_fix(git_repo):
    git, base = repo(git_repo, {"Dockerfile": f"FROM node:20@{D1}\n"})
    lane = image.run(git, base, {"app": D3}, [os_rec("CVE-1")], _reg(), no_scan)
    assert lane.commits == [] and lane.reasons == {"CVE-1": "no-fix"} and git_repo.git("rev-list", "--count", "HEAD") == "1"


def test_a_tag_only_from_with_no_os_fixes_is_left_alone_and_own_scan_acts_on_digest_pins_only(git_repo):
    git, base = repo(git_repo, {"Dockerfile": f"FROM node:20\nFROM alpine:3.21@{D1}\n"})
    lane = image.run(git, base, {"app": D3}, [], _reg(), no_scan, own_scan=True)
    assert (git_repo.path / "Dockerfile").read_bytes().decode() == f"FROM node:20\nFROM alpine:3.21@{D2}\n" and lane.expected == {}
    git2, base2 = repo(git_repo, {"Dockerfile": "FROM node:20\n"})
    assert image.run(git2, base2, {"app": D3}, [], _reg(), no_scan).commits == []  # no fixable OS id: no run for a tag-only FROM


def test_expected_ids_are_those_the_new_base_no_longer_has_and_the_rest_is_image_unfixed(git_repo):
    git, base = repo(git_repo, {"Dockerfile": "FROM node:20\n"})
    seen = []
    lane = image.run(git, base, {"app": D3}, [os_rec("CVE-1"), os_rec("CVE-2"), os_rec("CVE-3", cls="lang"), os_rec("CVE-4", images=["other"])], _reg(),
                     lambda ref, platform=None: seen.append(ref) or scanned({"CVE-2"}))
    assert seen == [f"docker.io/library/node@{D1}"]
    assert lane.expected == {"CVE-1": (f"Dockerfile@{D1}",)} and lane.reasons == {"CVE-2": "image-unfixed"}
    out = account("image", [os_rec("CVE-1"), os_rec("CVE-2"), os_rec("CVE-5", fixed="")], expected=lane.expected, image=lane.reasons)
    assert out.expected == lane.expected and out.leftovers == {"CVE-2": "image-unfixed", "CVE-5": "no-fix"}


def test_only_the_runtime_stage_decides_the_expected_ids(git_repo):
    git, base = repo(git_repo, {"Dockerfile": "FROM maven:3.9 AS build\nFROM node:20 AS run\nFROM run\n"})
    r = _reg()
    r.digests["docker.io/library/maven", "3.9"] = D3
    seen = []
    lane = image.run(git, base, {"app": D3}, [os_rec("CVE-1")], r, lambda ref, platform=None: seen.append(ref) or scanned())
    assert seen == [f"docker.io/library/node@{D1}"] and list(lane.expected) == ["CVE-1"] and len(lane.commits) == 1


def test_private_registry_arg_references_and_untagged_froms_are_leftovers_and_never_touched(git_repo):
    for text, reason in (("FROM registry.corp.example/team/base:1.0\n", "image: private-registry"), ("FROM ghcr.io/x/y:1\n", "image: private-registry"),
                         ("ARG B=node:20\nFROM ${B}\n", "image-unfixed"), ("FROM node\n", "image-unfixed"), (f"FROM node@{D1}\n", "image-unfixed"),
                         ("FROM node:99\n", "no-fix")):
        git, base = repo(git_repo, {"Dockerfile": text})
        r = _reg()
        r.private.add("ghcr.io/x/y")
        if "corp" in text:
            r.private.add("registry.corp.example/team/base")
        lane = image.run(git, base, {"app": D3}, [os_rec("CVE-1")], r, no_scan)
        assert (lane.commits, lane.reasons) == ([], {"CVE-1": reason}), text
        assert (git_repo.path / "Dockerfile").read_bytes().decode() == text


def test_images_without_a_dockerfile_jib_or_ambiguous_are_leftovers(git_repo):
    cases = [({"build.gradle": "plugins { id 'com.google.cloud.tools.jib' }"}, "image: unsupported-build"),
             ({"pom.xml": "<plugin>jib-maven-plugin</plugin>", "docker/Dockerfile": "FROM node:20\n"}, "image: unsupported-build"),
             ({"README.md": "x"}, "image: no-dockerfile"),
             ({"a/Dockerfile": "FROM node:20\n", "b/Dockerfile": "FROM node:20\n"}, "image: no-dockerfile"),
             ({"a/Dockerfile": "FROM node:20\n", "app/Dockerfile": "FROM node:20\n"}, None)]
    for n, (files, reason) in enumerate(cases):
        git, base = repo(git_repo, {**{p: None for p in git_repo.git("ls-files").split()}, **files})
        lane = image.run(git, base, {"org/app": D3}, [os_rec("CVE-1")], _reg(), no_scan)
        assert lane.reasons.get("CVE-1") == reason, n
        assert bool(lane.commits) == (reason is None)
    assert account("image", [os_rec("CVE-1")], image={"CVE-1": "image: unsupported-build"}).leftovers == {"CVE-1": "image: unsupported-build"}


def test_the_dockerfile_of_an_image_is_found_by_its_name(git_repo):
    paths = ["Dockerfile", "svc/Dockerfile", "Dockerfile.core", "web.Dockerfile", "src/Dockerfile.bak.txt"]
    read = lambda p: ""
    assert image.discover("org/core", paths, read) == ("Dockerfile.core", "")
    assert image.discover("web", paths, read) == ("web.Dockerfile", "")
    assert image.discover("svc", paths, read) == ("svc/Dockerfile", "")
    assert image.discover("other", paths, read) == (None, "image: no-dockerfile")


def test_the_deps_lane_does_not_answer_for_an_os_id():
    assert account("deps", [os_rec("CVE-1")]).leftovers == {} and account("image", [os_rec("CVE-1")]).leftovers == {"CVE-1": "image-unfixed"}


def test_the_digest_trigger_is_for_digest_pins_that_differ_from_the_registry_and_tag_only_has_none(git_repo):
    stages = image.parse(f"FROM node:20@{D1}\nFROM alpine:3.21\nFROM node:20@{D1} AS x\nFROM x\n")
    assert image.pinned(stages, "Dockerfile") == {"Dockerfile:0=docker.io/library/node:20": D1, "Dockerfile:2=docker.io/library/node:20": D1}
    now = image.digests(stages, _reg())
    assert now == {"docker.io/library/node:20": D1, "docker.io/library/alpine:3.21": D2}
    assert not image.stale(image.pinned(stages), now)
    assert image.stale(image.pinned(stages), {**now, "docker.io/library/node:20": D3})
    assert image.stale({":0=docker.io/library/node:20": D1, ":5=docker.io/library/node:20": D3}, now)  # per FROM line: one stale pin is enough
    assert not image.stale({":0=docker.io/library/gone:1": D1}, now)  # no registry answer: no trigger
    tag_only = image.parse("FROM alpine:3.21\n")
    assert not image.stale(image.pinned(tag_only), {"docker.io/library/alpine:3.21": D3})


def test_every_reference_and_tag_is_validated_before_it_is_written(git_repo):
    stage = image.parse("FROM node:20\n")[0]
    for tag, digest in (("20\nRUN evil", D1), ("20 AS x", D1), ("20", D1 + "\n"), ("20", "sha256:zz"), ("", D1), ("a" * 129, D1)):
        with pytest.raises(RegistryError):
            image.render(stage, tag, digest)
    assert image.render(stage, "20.1", D1) == f"node:20.1@{D1}"
    for bad in ("node:20\nRUN x", "node:2 0", "nod\ne", "node:20@sha256:xyz", "no$de:1", "Node:1", "a//b:1", "node:"):
        assert image.parse_ref(bad) is None, bad
    # a hostile tag list from the registry never reaches the file
    git, base = repo(git_repo, {"Dockerfile": "FROM alpine:3.21.4\n"})
    r = FakeRegistry(NOW)
    r.tags["docker.io/library/alpine"] = ["3.21.5\nRUN evil"]
    r.digests["docker.io/library/alpine", "3.21.5\nRUN evil"] = D2
    r.digests["docker.io/library/alpine", "3.21.4"] = D1
    image.run(git, base, {"app": D3}, [os_rec("CVE-1")], r, no_scan)  # the odd tag is not a patch tag: ignored
    assert (git_repo.path / "Dockerfile").read_bytes().decode() == f"FROM alpine:3.21.4@{D1}\n"
    git_repo.git("checkout", "-q", "--", "Dockerfile")
    r.digests["docker.io/library/alpine", "3.21.4"] = D1 + "\nRUN evil"  # a digest that is not one
    with pytest.raises(RegistryError):
        image.run(git, base, {"app": D3}, [os_rec("CVE-1")], r, no_scan)
    # a Dockerfile path that is not plain never reaches a trailer
    assert image.discover("x", ["a\nb/Dockerfile"], lambda p: "") == (None, "image: no-dockerfile")


# ---- the registry part -------------------------------------------------------------------------------------------------------

class Wire:
    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def __call__(self, method, url, headers, body):
        self.calls.append((url, dict(headers)))
        answer = self.answers[url]
        if isinstance(answer, list):
            answer = answer.pop(0)
        return answer if isinstance(answer, Response) else Response(200, json.dumps(answer).encode() if not isinstance(answer, bytes) else answer)


HUB = "https://registry-1.docker.io/v2/library/node"


CHALLENGE = 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/node:pull"'
TOKEN = "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/node:pull"


def test_registry_digest_is_the_header_of_a_head_after_an_anonymous_token_else_the_sha256_of_a_get_checked_against_its_header():
    body = b'{"manifests":[]}'
    real = "sha256:" + hashlib.sha256(body).hexdigest()
    wire = Wire({f"{HUB}/manifests/20": [Response(401, b"", {"www-authenticate": CHALLENGE}), Response(200, b"", {"docker-content-digest": D1})], TOKEN: {"token": "tok.en-1"}})
    reg = Registry(wire)
    assert reg.digest("docker.io/library/node", "20") == D1 and reg.digest("docker.io/library/node", "20") == D1  # cached
    assert wire.calls[-1][1]["Authorization"] == "Bearer tok.en-1" and "manifest.list" in wire.calls[0][1]["Accept"] and len(wire.calls) == 3
    wire = Wire({f"{HUB}/manifests/20": [Response(200), Response(200, body, {"docker-content-digest": real})]})
    assert Registry(wire).digest("docker.io/library/node", "20") == real  # no header on the HEAD: a GET, computed
    wire = Wire({f"{HUB}/manifests/20": [Response(200), Response(200, body, {"docker-content-digest": D1})]})
    with pytest.raises(RegistryError, match="does not match"):
        Registry(wire).digest("docker.io/library/node", "20")


def test_an_expired_token_is_dropped_and_the_challenge_redone_once():
    wire = Wire({f"{HUB}/manifests/20": [Response(401, b"", {"www-authenticate": CHALLENGE}), Response(200, b"", {"docker-content-digest": D1}),
                                         Response(401, b"", {"www-authenticate": CHALLENGE}), Response(200, b"", {"docker-content-digest": D2})],
                 TOKEN: [{"token": "old"}, {"token": "new"}]})
    reg = Registry(wire)
    assert reg.digest("docker.io/library/node", "20") == D1 and reg.tokens["docker.io/library/node"] == "old"
    reg.manifests.clear()
    assert reg.digest("docker.io/library/node", "20") == D2 and reg.tokens["docker.io/library/node"] == "new"
    # a token that is refused again after a fresh one is Denied, not another round
    wire = Wire({f"{HUB}/manifests/20": [Response(401, b"", {"www-authenticate": CHALLENGE})] * 3, TOKEN: [{"token": "a"}]})
    with pytest.raises(Denied):
        Registry(wire).digest("docker.io/library/node", "20")


def test_a_cross_host_redirect_keeps_accept_and_drops_only_authorization():
    wire = Wire({f"{HUB}/manifests/20": [Response(302, b"", {"location": "https://auth.docker.io/blob"})], "https://auth.docker.io/blob": Response(200, b"", {"docker-content-digest": D1})})
    reg = Registry(wire)
    reg.tokens["docker.io/library/node"] = "tok"
    assert reg.digest("docker.io/library/node", "20") == D1
    assert wire.calls[0][1]["Authorization"] == "Bearer tok" and "Authorization" not in wire.calls[1][1] and "manifest.list" in wire.calls[1][1]["Accept"]


def test_image_bodies_are_capped_at_4_mib_and_the_other_listed_registries_are_reachable():
    wire = Wire({f"{HUB}/tags/list?n=1000": b"x" * (4 * 1024 * 1024 + 1), "https://nvcr.io/v2/nvidia/cuda/manifests/12": Response(200, b"", {"docker-content-digest": D1})})
    with pytest.raises(RegistryError, match="over"):
        Registry(wire).image_tags("docker.io/library/node")
    assert Registry(wire).digest("nvcr.io/nvidia/cuda", "12") == D1
    for host in ("registry.k8s.io", "public.ecr.aws", "registry.access.redhat.com", "docker.elastic.co"):
        assert Registry(Wire({f"https://{host}/v2/a/b/manifests/1": Response(200, b"", {"docker-content-digest": D2})})).digest(f"{host}/a/b", "1") == D2


def test_the_tag_page_cap_is_truncated_and_the_lane_says_so(monkeypatch, git_repo):
    pages = {f"{HUB}/tags/list?n=1000": Response(200, b'{"tags":["20"]}', {"link": '</v2/library/node/tags/list?last=20&n=1000>; rel="next"'}),
             f"{HUB}/tags/list?last=20&n=1000": Response(200, b'{"tags":["21"]}', {"link": '</v2/library/node/tags/list?last=20&n=1000>; rel="next"'})}
    monkeypatch.setattr("sca.backport.registry.TAG_PAGES", 2)
    with pytest.raises(Truncated):
        Registry(Wire(pages)).image_tags("docker.io/library/node")
    git, base = repo(git_repo, {"Dockerfile": "FROM node:20.1.1\n"})
    r = FakeRegistry(NOW)
    r.tags["docker.io/library/node"] = []
    r.image_tags = lambda image: (_ for _ in ()).throw(Truncated("x"))
    lane = image.run(git, base, {"app": D3}, [os_rec("CVE-1")], r, no_scan)
    assert (lane.commits, lane.reasons, lane.details) == ([], {"CVE-1": "no-fix"}, {"CVE-1": "tag list truncated"})


def test_base_registry_credentials_go_to_its_host_only():
    env = {"BASE_REGISTRY_USER": "u", "BASE_REGISTRY_PASSWORD": "p"}
    basic = "Basic " + base64.b64encode(b"u:p").decode()
    url = "https://reg.corp.example.com/v2/team/img/manifests/1"
    wire = Wire({url: Response(200, b"", {"docker-content-digest": D1}), f"{HUB}/manifests/20": Response(200, b"", {"docker-content-digest": D2})})
    reg = Registry(wire, base_registry="reg.corp.example.com", env=env)
    assert reg.digest("reg.corp.example.com/team/img", "1") == D1 and wire.calls[0][1]["Authorization"] == basic
    assert reg.digest("docker.io/library/node", "20") == D2 and "Authorization" not in wire.calls[1][1]
    # a bearer realm of the base host is asked with the credentials, any other realm is refused (nothing sent)
    wire = Wire({url: [Response(401, b"", {"www-authenticate": 'Bearer realm="https://reg.corp.example.com/token",service="s"'}), Response(200, b"", {"docker-content-digest": D1})],
                 "https://reg.corp.example.com/token?service=s": {"token": "t"}})
    assert Registry(wire, base_registry="reg.corp.example.com", env=env).digest("reg.corp.example.com/team/img", "1") == D1
    assert wire.calls[1][1]["Authorization"] == basic and wire.calls[2][1]["Authorization"] == "Bearer t"
    wire = Wire({url: Response(401, b"", {"www-authenticate": 'Bearer realm="https://evil.example/token"'})})
    with pytest.raises(RegistryError):
        Registry(wire, base_registry="reg.corp.example.com", env=env).digest("reg.corp.example.com/team/img", "1")
    assert all("evil" not in c[0] for c in wire.calls)
    wire = Wire({url: Response(401, b"", {"www-authenticate": 'Bearer realm="https://other.corp.example.com/token"'})})
    with pytest.raises(RegistryError):
        Registry(wire, base_registry="reg.corp.example.com", env=env).digest("reg.corp.example.com/team/img", "1")
    # without the policy key the host is not contacted; the credentials alone do nothing
    with pytest.raises(Denied):
        Registry(Wire({}), env=env).digest("reg.corp.example.com/team/img", "1")


def test_registry_tags_follow_pages_and_drop_names_that_are_not_tags():
    wire = Wire({f"{HUB}/tags/list?n=1000": Response(200, json.dumps({"tags": ["20", "bad tag", "20.1.0"]}).encode(), {"link": '</v2/library/node/tags/list?last=20.1.0&n=1000>; rel="next"'}),
                 f"{HUB}/tags/list?last=20.1.0&n=1000": {"tags": ["21", "x\ny", 5]}})
    assert Registry(wire).image_tags("docker.io/library/node") == ["20", "20.1.0", "21"]


def test_registry_refuses_unlisted_hosts_http_redirects_and_unnamed_images_without_any_request():
    wire = Wire({})
    reg = Registry(wire)
    for bad in ("registry.corp.example/team/base", "docker.io/Library/node", "docker.io/a//b", "localhost:5000/x"):
        with pytest.raises(Denied):
            reg.digest(bad, "1")
    with pytest.raises(RegistryError):
        reg.digest("docker.io/library/node", "20\nx")
    assert wire.calls == []
    redirect = Wire({f"{HUB}/manifests/1": Response(302, b"", {"location": "https://evil.example/x"}), f"{HUB}/manifests/2": Response(302, b"", {"location": "http://registry-1.docker.io/x"})})
    for tag in ("1", "2"):
        with pytest.raises(RegistryError):
            Registry(redirect).digest("docker.io/library/node", tag)


def test_registry_maps_a_refused_token_to_denied_and_a_missing_tag_to_lookup():
    challenge = 'Bearer realm="https://auth.docker.io/token",service="s"'
    wire = Wire({f"{HUB}/manifests/20": Response(401, b"", {"www-authenticate": challenge}), "https://auth.docker.io/token?service=s": {"token": "t"}})
    with pytest.raises(Denied):
        Registry(wire).digest("docker.io/library/node", "20")
    with pytest.raises(LookupError):
        Registry(Wire({f"{HUB}/manifests/9": Response(404)})).digest("docker.io/library/node", "9")
    wire = Wire({f"{HUB}/manifests/20": Response(401, b"", {"www-authenticate": 'Bearer realm="https://evil.example/token"'})})
    with pytest.raises(RegistryError):
        Registry(wire).digest("docker.io/library/node", "20")


def test_findings_carry_the_images_of_a_record():
    rep = {"targets": [{"id": "t1", "kind": "image", "image": "app", "image_digest": D1}, {"id": "t2", "kind": "fs", "image": None, "image_digest": None}],
           "versions": []}
    v = {"ref": "1.2.3", "targets": ["t1", "t2"], "vulns": [{"id": "CVE-1", "pkg": "p", "class": "os", "severity": "HIGH", "fixed": "1", "where": ["t1", "t2"]},
                                                           {"id": "CVE-2", "pkg": "p", "class": "lang", "severity": "HIGH", "fixed": "1"},
                                                           {"id": "CVE-3", "pkg": "npm", "class": "lang", "severity": "HIGH", "fixed": "1", "where": ["t1"]}]}
    found = line_findings(rep, v)
    assert [r.images for r in found.records] == [("app",), (), ("app",)]
    assert [r.in_source for r in found.records] == [True, True, False]  # only the last was found in an image alone


def test_trivy_ids_reads_the_vulnerability_ids_of_the_scan(monkeypatch):
    import subprocess

    import sca.trivy as t

    def fake(args, env, cwd=None, capture=False):
        out = args[args.index("--output") + 1]
        Path(out).write_text(json.dumps({"Results": [{"Vulnerabilities": [{"VulnerabilityID": "CVE-1"}, {"VulnerabilityID": "CVE-2"}]}, {}]}))
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(t, "trivy", fake)
    assert image.trivy_scan("x@" + D1) == scanned({"CVE-1", "CVE-2"}, ())


# ---- review fixes -------------------------------------------------------------------------------------------------------------

def test_images_that_share_one_dockerfile_rewrite_it_once_from_the_base_content(git_repo):
    git, base = repo(git_repo, {"Dockerfile": "FROM node:20\nRUN true\n"})
    (git_repo.path / "Dockerfile").write_text("FROM node:99\n")  # the working copy differs: the lane reads Base
    lane = image.run(git, base, {"a": D3, "b": D3}, [os_rec("CVE-1", images=["a"]), os_rec("CVE-2", images=["b"])], _reg(), no_scan)
    assert (git_repo.path / "Dockerfile").read_bytes().decode() == f"FROM node:20@{D1}\nRUN true\n"
    assert len(lane.commits) == 1 and set(lane.expected) == {"CVE-1", "CVE-2"}


def test_an_id_is_expected_only_when_its_package_is_in_the_new_base_and_the_id_is_gone(git_repo):
    git, base = repo(git_repo, {"Dockerfile": "FROM node:20\n"})
    recs = [os_rec("CVE-1"), Record("CVE-2", "curl", "os", "HIGH", False, True, "1"), os_rec("CVE-3")]
    lane = image.run(git, base, {"app": D3}, recs, _reg(), lambda ref, platform=None: scanned({"CVE-3"}, ("libssl",)))  # curl comes from a RUN layer
    assert lane.expected == {"CVE-1": (f"Dockerfile@{D1}",)} and lane.reasons == {"CVE-2": "image-unfixed", "CVE-3": "image-unfixed"}


def test_library_ids_found_only_in_images_are_image_lane_ids_and_every_id_gets_one_reason(git_repo):
    git, base = repo(git_repo, {"Dockerfile": "FROM node:20\n"})
    npm = Record("GHSA-1", "npm", "lang", "HIGH", False, True, "10.1", in_source=False)
    lodash = Record("CVE-9", "lodash", "lang", "HIGH", False, True, "4.17.21")  # in a manifest: deps lane
    lane = image.run(git, base, {"app": D3}, [npm, lodash, os_rec("CVE-1")], _reg(), lambda ref, platform=None: scanned((), ("libssl", "npm")))
    assert set(lane.expected) == {"GHSA-1", "CVE-1"}
    records = [npm, lodash, os_rec("CVE-1")]
    out = account("image", records, expected=lane.expected, image=lane.reasons)
    assert set(out.expected) == {"GHSA-1", "CVE-1"} and not out.leftovers and not out.closed
    assert account("deps", records).leftovers == {"CVE-9": "no-direct-path"}  # the library id found in an image only is not the deps lane's
    assert account("image", [npm], image={"GHSA-1": "image: not-predicted"}).leftovers == {"GHSA-1": "image: not-predicted"}


def test_a_failed_scan_keeps_the_commit_and_gives_not_predicted_and_so_does_an_own_scan_run(git_repo):
    git, base = repo(git_repo, {"Dockerfile": "FROM node:20\n"})

    def broken(ref, platform=None):
        raise RegistryError("trivy failed")

    lane = image.run(git, base, {"app": D3}, [os_rec("CVE-1")], _reg(), broken)
    assert len(lane.commits) == 1 and lane.expected == {} and lane.reasons == {"CVE-1": "image: not-predicted"} and not lane.predicted
    git_repo.git("reset", "-q", "--hard", base)
    git2, _ = repo(git_repo, {"Dockerfile": f"FROM node:20@{D3}\n"})
    own = image.run(git2, git_repo.git("rev-parse", "HEAD"), {"app": D3}, [], _reg(), broken, own_scan=True)
    assert len(own.commits) == 1 and own.expected == {} and not own.predicted


def test_a_successful_scan_that_predicts_no_id_makes_no_commit_and_the_ids_are_no_fix_on_an_unknown_released_digest(git_repo):
    git, base = repo(git_repo, {"Dockerfile": "FROM node:20\n"})
    lane = image.run(git, base, {"app": D3}, [os_rec("CVE-1")], _reg(), lambda ref, platform=None: scanned({"CVE-1"}))
    assert lane.commits == [] and lane.expected == {} and lane.reasons == {"CVE-1": "no-fix"} and lane.predicted
    assert git_repo.git("rev-parse", "HEAD") == base and git_repo.git("status", "--porcelain") == ""


def test_a_digest_move_of_a_builder_stage_only_makes_no_commit(git_repo):
    git, base = repo(git_repo, {"Dockerfile": f"FROM node:20@{D3} AS build\nFROM scratch\n"})
    lane = image.run(git, base, {"app": D3}, [os_rec("CVE-1")], _reg(), no_scan)
    assert lane.commits == [] and lane.expected == {} and git_repo.git("rev-parse", "HEAD") == base


def test_a_moved_runtime_base_with_no_fixable_ids_makes_no_commit(git_repo):
    git, base = repo(git_repo, {"Dockerfile": "FROM node:20\n"})
    lane = image.run(git, base, {"app": D3}, [], _reg(), no_scan)
    assert lane.commits == [] and lane.expected == {} and lane.predicted and git_repo.git("rev-parse", "HEAD") == base


def test_a_tag_only_from_still_on_the_released_digest_gets_no_edit_and_no_fix(git_repo):
    git, base = repo(git_repo, {"Dockerfile": "FROM node:20\n"})
    lane = image.run(git, base, {"app": D3}, [os_rec("CVE-1")], _reg(), no_scan, released={"docker.io/library/node:20": D1})
    assert lane.commits == [] and lane.reasons == {"CVE-1": "no-fix"}


def test_the_runtime_stage_is_the_release_target_when_given_and_the_scan_gets_a_literal_platform(git_repo):
    text = "FROM --platform=linux/arm64 node:20 AS run\nFROM maven:3.9 AS build\n"
    git, base = repo(git_repo, {"Dockerfile": text})
    r = _reg()
    r.digests["docker.io/library/maven", "3.9"] = D3
    calls = []
    image.run(git, base, {"app": D3}, [os_rec("CVE-1")], r, lambda ref, platform=None: calls.append((ref, platform)) or scanned(), target_stage="run")
    assert calls == [(f"docker.io/library/node@{D1}", "linux/arm64")]
    assert image.runtime(image.parse(text)).alias == "build" and image.runtime(image.parse(text), "run").alias == "run"
    assert image.parse("FROM --platform=$BUILDPLATFORM node:20")[0].platform is None and image.parse("FROM --platform=evil;x node:20")[0].platform is None


def test_an_arg_from_counts_for_hashes_and_the_trigger_with_its_substituted_reference_but_is_never_rewritten(git_repo):
    text = f"ARG B=node:20@{D1}\nFROM ${{B}}\n"
    stages = image.parse(text)
    assert stages[0].kind == "arg" and image.pinned(stages, "Dockerfile") == {"Dockerfile:1=docker.io/library/node:20": D1}
    assert image.digests(stages, _reg()) == {"docker.io/library/node:20": D1}
    assert image.stale(image.pinned(stages), {"docker.io/library/node:20": D3})
    git, base = repo(git_repo, {"Dockerfile": text})
    lane = image.run(git, base, {"app": D3}, [os_rec("CVE-1")], _reg(), no_scan)
    assert lane.commits == [] and lane.reasons == {"CVE-1": "image-unfixed"} and (git_repo.path / "Dockerfile").read_bytes().decode() == text


def test_the_parser_skips_a_bom_continuations_heredocs_and_honours_escape():
    bom = image.parse("﻿FROM node:20\n")
    assert [(s.kind, s.span) for s in bom] == [("external", (6, 13))]
    assert image.rewrite("﻿FROM node:20\n", {0: "X"}, bom) == "﻿FROM X\n"
    assert froms("RUN echo a \\\n  FROM x:1 \\\n  && b\nFROM node:20") == [("external", "docker.io/library/node:20", None, None)]
    assert froms("RUN echo a \\\n# note\n\nFROM x:1\nFROM node:20") == [("external", "docker.io/library/node:20", None, None)]
    assert froms("RUN <<EOF\nFROM evil:1\nEOF\nFROM node:20") == [("external", "docker.io/library/node:20", None, None)]
    assert froms("COPY <<-'EOT' /a\n\tFROM evil:1\n\tEOT\nFROM node:20") == [("external", "docker.io/library/node:20", None, None)]
    # `# escape=` changes the continuation character: a trailing backslash no longer continues, a trailing backtick does
    assert froms("# escape=`\nRUN a \\\nFROM node:20\nRUN b `\nFROM evil:1\nFROM alpine:3") == [("external", "docker.io/library/node:20", None, None),
                                                                                                    ("external", "docker.io/library/alpine:3", None, None)]
    assert froms("# syntax=docker/dockerfile:1\n# escape=`\nRUN b `\nFROM evil:1\nFROM a:1")[0][1] == "docker.io/library/a:1"
    assert froms("# not a directive\n# escape=`\nRUN b `\nFROM a:1\nFROM c:1") == [("external", "docker.io/library/a:1", None, None), ("external", "docker.io/library/c:1", None, None)]


def test_a_symlinked_dockerfile_and_dotted_paths_are_refused(git_repo):
    (git_repo.path / "Dockerfile.real").write_text("FROM node:20\n")
    (git_repo.path / "link").write_text("Dockerfile.real")
    blob = git_repo.git("hash-object", "-w", "link")
    (git_repo.path / "link").unlink()
    git_repo.git("update-index", "--add", "--cacheinfo", f"120000,{blob},Dockerfile")  # a symlink entry, whatever the platform
    git_repo.git("add", "Dockerfile.real")
    git_repo.git("commit", "-q", "-m", "x")
    base = git_repo.git("rev-parse", "HEAD")
    assert "Dockerfile" not in image.tree(Git(git_repo.path, protected=()), base) and "Dockerfile.real" in image.tree(Git(git_repo.path, protected=()), base)
    assert image.safe("a/b/Dockerfile") and not image.safe("../Dockerfile") and not image.safe("a/../Dockerfile") and not image.safe("a//b") and not image.safe("./a")
    assert image.discover("x", ["../Dockerfile", "a/../Dockerfile"], lambda p: "") == (None, "image: no-dockerfile")


def test_doc_files_are_not_dockerfiles():
    assert image.discover("x", ["Dockerfile.md", "Dockerfile.txt", "docs/Dockerfile.rst"], lambda p: "") == (None, "image: no-dockerfile")
    assert image.discover("x", ["Dockerfile.md", "Dockerfile"], lambda p: "") == ("Dockerfile", "")


def test_unknown_released_digests_give_a_pin_only_commit_and_a_known_equal_one_is_no_fix(git_repo):
    git, base = repo(git_repo, {"Dockerfile": "FROM node:20\n"})
    lane = image.run(git, base, {"app": D3}, [os_rec("CVE-1")], _reg(), no_scan, released={})  # what job.build passes: nothing known
    assert (git_repo.path / "Dockerfile").read_bytes().decode() == f"FROM node:20@{D1}\n"
    assert [c.stack_ids for c in lane.commits] == [[f"Dockerfile@{D1}"]] and "CVE-1" not in lane.reasons
    git2, base2 = repo(git_repo, {"Dockerfile": "FROM node:20\n"})
    lane = image.run(git2, base2, {"app": D3}, [os_rec("CVE-1")], _reg(), no_scan, released={"docker.io/library/node:20": D1})
    assert lane.commits == [] and lane.reasons == {"CVE-1": "no-fix"}


def test_a_pin_that_closes_nothing_on_an_unknown_released_digest_is_no_fix_not_image_unfixed(git_repo):
    git, base = repo(git_repo, {"Dockerfile": "FROM node:20\n"})
    still = lambda ref, platform=None: scanned(["CVE-1"])
    lane = image.run(git, base, {"app": D3}, [os_rec("CVE-1")], _reg(), still, released={})
    assert lane.commits == [] and lane.reasons == {"CVE-1": "no-fix"}
    git2, base2 = repo(git_repo, {"Dockerfile": f"FROM node:20@{D3}\n"})  # a pinned FROM is proven by its digest: image-unfixed
    lane = image.run(git2, base2, {"app": D3}, [os_rec("CVE-1")], _reg(), still, released={})
    assert lane.reasons == {"CVE-1": "image-unfixed"}
