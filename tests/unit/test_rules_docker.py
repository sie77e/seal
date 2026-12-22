from __future__ import annotations

import pytest

from seal.core.models import Severity
from seal.core.rules_docker import check_dockerfile, is_dockerfile_path


def _hits(content: str) -> list[tuple[str, int]]:
    return [(f.rule_id, f.line) for f in check_dockerfile("Dockerfile", content)]


@pytest.mark.parametrize(
    "path",
    ["Dockerfile", "dockerfile", "a/b/Dockerfile.dev", "api.Dockerfile", "API.DOCKERFILE"],
)
def test_dockerfile_paths(path: str) -> None:
    assert is_dockerfile_path(path)


@pytest.mark.parametrize(
    "path", ["Dockerfiles", "my-dockerfile", "Dockerfile/readme.md", "compose.yml"]
)
def test_non_dockerfile_paths(path: str) -> None:
    assert not is_dockerfile_path(path)


@pytest.mark.parametrize(
    "image",
    [
        "python:3.12-slim",
        "scratch",
        "python@sha256:" + "0" * 64,
        "registry.local:5000/app:1.0",
        "--platform=$BUILDPLATFORM python:3.12",
    ],
)
def test_pinned_image_clean(image: str) -> None:
    assert _hits(f"FROM {image}\nUSER appuser\n") == []


@pytest.mark.parametrize(
    "image",
    ["python:latest", "python", "registry.local:5000/app", "--platform=linux/amd64 python"],
)
def test_unpinned_image(image: str) -> None:
    findings = check_dockerfile("svc/Dockerfile", f"from {image}\nUSER appuser\n")

    assert [(f.rule_id, f.severity, f.path, f.line) for f in findings] == [
        ("DOCKER001", Severity.HIGH, "svc/Dockerfile", 1)
    ]
    assert findings[0].remediation


def test_multi_stage_root_builder_and_stage_alias_clean() -> None:
    content = (
        "FROM --platform=$BUILDPLATFORM golang:1.22 AS Builder\n"
        "USER root\n"
        "FROM builder\n"
        "USER appuser\n"
    )

    assert _hits(content) == []


def test_alias_is_not_known_before_it_is_defined() -> None:
    assert _hits("FROM base\nUSER app\nFROM python:3.12 AS base\nUSER app\n") == [("DOCKER001", 1)]


def test_missing_user_reports_final_from_line() -> None:
    content = "FROM python:3.12 AS build\nUSER app\nFROM python:3.12\nRUN true\n"

    assert _hits(content) == [("DOCKER002", 3)]


@pytest.mark.parametrize("user", ["root", "root:root", "0", "0:0"])
def test_root_user(user: str) -> None:
    findings = check_dockerfile("Dockerfile", f"FROM python:3.12\nUSER app\nUSER {user}\n")

    assert [(f.rule_id, f.severity, f.line) for f in findings] == [("DOCKER002", Severity.HIGH, 3)]
    assert findings[0].remediation


def test_last_user_wins() -> None:
    assert _hits("FROM python:3.12\nUSER root\nuser appuser:appuser\n") == []


def test_add_with_continuation_keeps_start_line() -> None:
    content = (
        "# syntax comment\n"
        "FROM python:3.12\n"
        "\n"
        "RUN echo a \\\n"
        "    && echo b\n"
        "ADD \\\n"
        "  # interleaved comment\n"
        "  app.tar.gz \\\n"
        "  /app/\n"
        "USER appuser\n"
    )
    findings = check_dockerfile("Dockerfile", content)

    assert [(f.rule_id, f.severity, f.line) for f in findings] == [
        ("DOCKER003", Severity.MEDIUM, 6)
    ]
    assert "COPY" in findings[0].remediation


@pytest.mark.parametrize("ports", ["22", "22/tcp", "22/udp", "80 22", "20-25"])
def test_expose_ssh(ports: str) -> None:
    findings = check_dockerfile("Dockerfile", f"FROM python:3.12\nEXPOSE {ports}\nUSER app\n")

    assert [(f.rule_id, f.severity, f.line) for f in findings] == [("DOCKER004", Severity.HIGH, 2)]
    assert findings[0].remediation


@pytest.mark.parametrize("ports", ["2200", "8022", "80 443/tcp", "$PORT"])
def test_expose_other_ports_clean(ports: str) -> None:
    assert _hits(f"FROM python:3.12\nEXPOSE {ports}\nUSER app\n") == []


def test_bom_and_empty_content() -> None:
    assert _hits("\ufeffFROM python:3.12\nUSER app\n") == []
    assert _hits("") == []
