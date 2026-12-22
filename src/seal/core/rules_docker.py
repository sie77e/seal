from __future__ import annotations

from collections.abc import Iterator

from seal.core.models import Finding, Severity


def is_dockerfile_path(rel_path: str) -> bool:
    name = rel_path.rsplit("/", 1)[-1].lower()
    return name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


def check_dockerfile(rel_path: str, content: str) -> list[Finding]:
    findings: list[Finding] = []

    def add(rule_id: str, severity: Severity, line: int, message: str, remediation: str) -> None:
        findings.append(Finding(rule_id, severity, rel_path, line, message, remediation))

    stages: set[str] = set()
    from_line = 0  # FROM line of the current stage; 0 before the first one
    user: tuple[int, str] | None = None

    for line, instruction, args in _instructions(content):
        if instruction == "FROM":
            from_line, user = line, None
            tokens = [token for token in args.split() if not token.startswith("--")]
            if not tokens:
                continue
            image = tokens[0]
            if image.lower() != "scratch" and image.lower() not in stages and _is_unpinned(image):
                add(
                    "DOCKER001",
                    Severity.HIGH,
                    line,
                    f"base image '{image}' is not pinned",
                    "Use a specific version tag or an @sha256: digest.",
                )
            if len(tokens) >= 3 and tokens[1].upper() == "AS":
                stages.add(tokens[2].lower())
        elif instruction == "USER":
            user = (line, args)
        elif instruction == "ADD":
            add(
                "DOCKER003",
                Severity.MEDIUM,
                line,
                "ADD can fetch URLs and unpack archives implicitly",
                "Use COPY; for remote URLs, download explicitly and verify a checksum.",
            )
        elif instruction == "EXPOSE" and any(_includes_ssh(port) for port in args.split()):
            add(
                "DOCKER004",
                Severity.HIGH,
                line,
                "SSH port 22 is exposed",
                "Remove port 22 and use 'docker exec' for shell access.",
            )

    remediation = "Add a non-root 'USER' instruction to the final stage."
    if from_line and user is None:
        add("DOCKER002", Severity.HIGH, from_line, "final stage has no USER", remediation)
    elif from_line and user is not None and _is_root(user[1]):
        add("DOCKER002", Severity.HIGH, user[0], "final stage runs as root", remediation)
    return findings


def _instructions(content: str) -> Iterator[tuple[int, str, str]]:
    """Yield (start line, INSTRUCTION, arguments) with backslash continuations joined."""
    buffer, start = "", 0
    for number, raw in enumerate(content.removeprefix("\ufeff").split("\n"), start=1):
        text = raw.rstrip()
        if not text or text.lstrip().startswith("#"):
            continue
        start = start or number
        if text.endswith("\\"):
            buffer += text[:-1]
            continue
        yield _split(start, buffer + text)
        buffer, start = "", 0
    if buffer.strip():
        yield _split(start, buffer)


def _split(line: int, text: str) -> tuple[int, str, str]:
    instruction, *rest = text.split(maxsplit=1) or [""]
    return line, instruction.upper(), rest[0].strip() if rest else ""


def _is_unpinned(image: str) -> bool:
    if "@sha256:" in image:
        return False
    # Only the last path segment can carry a tag; earlier colons are registry ports.
    _, colon, tag = image.rsplit("/", 1)[-1].partition(":")
    return not colon or tag == "latest"


def _is_root(user: str) -> bool:
    name = user.split(":", 1)[0].strip()
    return name == "root" or (name.isdecimal() and int(name) == 0)


def _includes_ssh(port: str) -> bool:
    low, _, high = port.split("/", 1)[0].partition("-")
    high = high or low
    return low.isdecimal() and high.isdecimal() and int(low) <= 22 <= int(high)
