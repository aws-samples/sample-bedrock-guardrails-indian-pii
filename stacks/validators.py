"""Synth-time validators.

``app.py`` runs these before it creates any stack, so ``cdk synth`` fails fast when a
pattern or setting breaks a documented limit.

Limits (see the README for links):
- Guardrails: up to 30 regexes in a sensitive information policy, 500 characters each,
  no lookaround.
- CloudWatch Logs custom data identifiers: up to 10 for each policy, 200 characters
  each, no parentheses.
"""

from __future__ import annotations

import re
import warnings
from collections.abc import Sequence

from pii_filter.patterns import CwlIdentifier, RegexFilter

MAX_GUARDRAIL_REGEXES = 30
MAX_GUARDRAIL_REGEX_LENGTH = 500
LOOKAROUND_TOKENS = ("(?=", "(?!", "(?<=", "(?<!")

MAX_CWL_IDENTIFIERS = 10
MAX_CWL_REGEX_LENGTH = 200


def validate_guardrail_regexes(regexes: Sequence[RegexFilter]) -> None:
    """Raise ``ValueError`` if a regex breaks a Guardrails limit."""
    if len(regexes) > MAX_GUARDRAIL_REGEXES:
        raise ValueError(
            f"Guardrails allows up to {MAX_GUARDRAIL_REGEXES} regexes; got {len(regexes)}"
        )
    for item in regexes:
        if len(item.pattern) > MAX_GUARDRAIL_REGEX_LENGTH:
            raise ValueError(
                f"Regex {item.name} is {len(item.pattern)} characters; "
                f"the limit is {MAX_GUARDRAIL_REGEX_LENGTH}"
            )
        for token in LOOKAROUND_TOKENS:
            if token in item.pattern:
                raise ValueError(f"Regex {item.name} uses lookaround ({token}), which isn't supported")
        try:
            re.compile(item.pattern)
        except re.error as exc:
            raise ValueError(f"Regex {item.name} doesn't compile: {exc}") from exc


def validate_cwl_identifiers(identifiers: Sequence[CwlIdentifier]) -> None:
    """Raise ``ValueError`` if a custom data identifier breaks a CloudWatch Logs limit."""
    if len(identifiers) > MAX_CWL_IDENTIFIERS:
        raise ValueError(
            f"CloudWatch Logs allows up to {MAX_CWL_IDENTIFIERS} custom data identifiers; "
            f"got {len(identifiers)}"
        )
    for item in identifiers:
        if len(item.regex) > MAX_CWL_REGEX_LENGTH:
            raise ValueError(
                f"Identifier {item.name} is {len(item.regex)} characters; "
                f"the limit is {MAX_CWL_REGEX_LENGTH}"
            )
        if "(" in item.regex or ")" in item.regex:
            raise ValueError(f"Identifier {item.name} contains parentheses, which aren't allowed")
        try:
            re.compile(item.regex)
        except re.error as exc:
            raise ValueError(f"Identifier {item.name} doesn't compile: {exc}") from exc


def validate_model_id(model_id: str) -> None:
    """Reject ``global.`` inference profiles and warn about non-India profiles."""
    if model_id.startswith("global."):
        raise ValueError(
            f"Model ID {model_id} uses a global inference profile, which routes outside India. "
            "Use an in. profile."
        )
    if not model_id.startswith("in."):
        warnings.warn(
            f"Model ID {model_id} isn't an in. geographic inference profile", stacklevel=2
        )


def validate_region(region: str) -> None:
    """Warn if the source Region isn't Asia Pacific (Mumbai)."""
    if region != "ap-south-1":
        warnings.warn(f"Source Region is {region}; the post assumes ap-south-1", stacklevel=2)
