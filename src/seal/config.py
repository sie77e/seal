from __future__ import annotations

import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, get_args

OutputFormat = Literal["terminal", "json", "markdown"]
FailOn = Literal["low", "medium", "high", "critical", "none"]

DEFAULT_FORMAT: OutputFormat = "terminal"
DEFAULT_FAIL_ON: FailOn = "high"
DEFAULT_MAX_FILE_BYTES = 1_048_576


class ConfigError(ValueError):
    """Invalid user-supplied configuration."""


@dataclass(frozen=True)
class ScanConfig:
    root: Path
    output_format: OutputFormat
    fail_on: FailOn
    max_file_bytes: int
    exclude_globs: tuple[str, ...]

    def __post_init__(self) -> None:
        _check_choice("format", self.output_format, get_args(OutputFormat))
        _check_choice("fail-on", self.fail_on, get_args(FailOn))
        if self.max_file_bytes <= 0:
            raise ConfigError(f"max-file-bytes must be positive, got {self.max_file_bytes}")

    @classmethod
    def from_sources(
        cls,
        root: Path,
        output_format: str | None = None,
        fail_on: str | None = None,
        max_file_bytes: int | str | None = None,
        exclude_globs: Iterable[str] = (),
        env: Mapping[str, str] | None = None,
    ) -> ScanConfig:
        """Build a config; explicit values win over environment, then defaults."""
        env = os.environ if env is None else env
        if output_format is None:
            output_format = env.get("SEAL_FORMAT") or DEFAULT_FORMAT
        if fail_on is None:
            fail_on = env.get("SEAL_FAIL_ON") or DEFAULT_FAIL_ON
        if max_file_bytes is None:
            max_file_bytes = env.get("SEAL_MAX_FILE_BYTES") or DEFAULT_MAX_FILE_BYTES
        try:
            max_bytes = int(max_file_bytes)
        except ValueError:
            raise ConfigError(
                f"max-file-bytes must be an integer, got {max_file_bytes!r}"
            ) from None
        return cls(root, output_format, fail_on, max_bytes, tuple(exclude_globs))


def _check_choice(name: str, value: str, allowed: tuple[str, ...]) -> None:
    if value not in allowed:
        raise ConfigError(f"invalid {name} {value!r}; expected one of: {', '.join(allowed)}")
