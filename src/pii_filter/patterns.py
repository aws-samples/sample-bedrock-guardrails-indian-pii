"""Load the pattern configuration from ``config/patterns.yaml``.

This module is the only reader of the YAML file. The AWS CDK stacks, the AWS Lambda
function, the boto3 example, and the tests all call :func:`load_patterns`, so every
component uses the same entities, regexes, and CloudWatch Logs identifiers.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

_REPO_CONFIG = Path(__file__).resolve().parents[2] / "config"
_BUNDLED_CONFIG = Path(__file__).resolve().parent / "config"


def _config_dir() -> Path:
    """Return the config directory: env override, bundled copy, or repository copy."""
    override = os.environ.get("PII_FILTER_CONFIG_DIR")
    if override:
        return Path(override)
    if (_BUNDLED_CONFIG / "patterns.yaml").exists():
        return _BUNDLED_CONFIG
    return _REPO_CONFIG


@dataclass(frozen=True)
class RegexFilter:
    """One Guardrails custom regex filter."""

    name: str
    pattern: str
    description: str


@dataclass(frozen=True)
class CwlIdentifier:
    """One CloudWatch Logs custom data identifier."""

    name: str
    regex: str


@dataclass(frozen=True)
class PatternSet:
    """Resolved pattern configuration."""

    entities: list[str]
    regexes: list[RegexFilter]
    cwl_identifiers: list[CwlIdentifier] = field(default_factory=list)

    def regex_by_name(self, name: str) -> RegexFilter:
        """Return the regex filter with ``name``."""
        for item in self.regexes:
            if item.name == name:
                return item
        raise KeyError(name)


def load_upi_handles(config_dir: Path | None = None) -> list[str]:
    """Return the UPI handle allowlist from ``upi_handles.yaml``."""
    path = (config_dir or _config_dir()) / "upi_handles.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    handles = [str(h) for h in data.get("handles", [])]
    for handle in handles:
        if not re.fullmatch(r"[A-Za-z]{2,64}", handle):
            raise ValueError(f"UPI handle {handle!r} must be 2-64 ASCII letters")
    return handles


def restricted_upi_pattern(template: str, handles: list[str]) -> str:
    """Build the restricted UPI pattern that matches only the listed handles."""
    if not handles:
        raise ValueError("The restricted UPI pattern needs at least one handle")
    return template.replace("{handles}", "|".join(handles))


def load_patterns(
    aadhaar_first_digit: str = "strict",
    use_restricted_upi: bool = False,
    config_dir: Path | None = None,
) -> PatternSet:
    """Load and resolve ``patterns.yaml``.

    Args:
        aadhaar_first_digit: ``strict`` gives ``[2-9]``; ``relaxed`` gives ``[0-9]``.
        use_restricted_upi: swap IN_UPI_ID for the restricted handle allowlist pattern.
        config_dir: override the directory that holds the YAML files.

    Returns:
        The resolved :class:`PatternSet`.
    """
    directory = config_dir or _config_dir()
    data = yaml.safe_load((directory / "patterns.yaml").read_text(encoding="utf-8"))
    guardrail = data["guardrail"]
    first_digit_map: dict[str, str] = guardrail["first_digit"]
    if aadhaar_first_digit not in first_digit_map:
        raise ValueError(
            f"aadhaarFirstDigit must be one of {sorted(first_digit_map)}, got {aadhaar_first_digit!r}"
        )
    first = first_digit_map[aadhaar_first_digit]

    regexes: list[RegexFilter] = []
    for item in guardrail["regexes"]:
        pattern = str(item["pattern"]).replace("{first}", first)
        if item["name"] == "IN_UPI_ID" and use_restricted_upi:
            pattern = restricted_upi_pattern(
                guardrail["restricted_upi_template"], load_upi_handles(directory)
            )
        regexes.append(RegexFilter(item["name"], pattern, item.get("description", "")))

    cwl = [CwlIdentifier(i["name"], i["regex"]) for i in data.get("cloudwatch_logs_identifiers", [])]
    return PatternSet(entities=list(guardrail["entities"]), regexes=regexes, cwl_identifiers=cwl)
