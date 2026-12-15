"""The base image facts read before the clone: pins and registry digests of the release images' Dockerfiles at Base (contents API plus registry)."""

from datetime import UTC, datetime

from fakes import FakeGitHub, FakeRegistry

from sca.backport import baseimage, image
from sca.backport.ghapi import GitHub

D1, D2 = "sha256:" + "1" * 64, "sha256:" + "2" * 64


def test_the_pins_and_the_current_registry_digests_of_the_dockerfile_of_each_release_image():
    fake, registry = FakeGitHub(), FakeRegistry(datetime(2026, 12, 14, tzinfo=UTC))
    fake.tree_paths = ["package.json", "app/Dockerfile", "docs/Dockerfile.md"]
    fake.contents["app/Dockerfile"] = f"FROM alpine:3.21@{D1} AS build\nFROM node:20\n"
    registry.digests["docker.io/library/alpine", "3.21"] = D2
    registry.digests["docker.io/library/node", "20"] = D1
    pins, digests = baseimage.fill(GitHub("t", fake), "example/repo", "a" * 40, {"app": "sha256:x", "app-again": "sha256:y"}, registry)
    assert pins == {"app/Dockerfile:0=docker.io/library/alpine:3.21": D1}
    assert digests == {"docker.io/library/alpine:3.21": D2, "docker.io/library/node:20": D1}
    assert image.stale(pins, digests)  # the pin differs from the registry: the digest trigger
    assert baseimage.fill(GitHub("t", fake), "example/repo", "a" * 40, {}, registry) == ({}, {})
