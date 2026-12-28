"""Synth-time validator tests (C10, C11, C48, C52)."""

from __future__ import annotations

import pytest

from pii_filter.patterns import CwlIdentifier, RegexFilter, load_patterns
from stacks.validators import (
    validate_cwl_identifiers,
    validate_guardrail_regexes,
    validate_model_id,
)


def test_default_patterns_pass() -> None:
    patterns = load_patterns()
    validate_guardrail_regexes(patterns.regexes)
    validate_cwl_identifiers(patterns.cwl_identifiers)


@pytest.mark.claim("C10")
@pytest.mark.parametrize("token", ["(?=", "(?!", "(?<=", "(?<!"])
def test_lookaround_rejected(token: str) -> None:
    with pytest.raises(ValueError, match="lookaround"):
        validate_guardrail_regexes([RegexFilter("X", f"a{token}b)", "")])


@pytest.mark.claim("C11")
def test_regex_length_limit() -> None:
    validate_guardrail_regexes([RegexFilter("OK", "a" * 500, "")])
    with pytest.raises(ValueError, match="500"):
        validate_guardrail_regexes([RegexFilter("LONG", "a" * 501, "")])


@pytest.mark.claim("C11")
def test_regex_count_limit() -> None:
    validate_guardrail_regexes([RegexFilter(f"R{i}", "a", "") for i in range(30)])
    with pytest.raises(ValueError, match="30"):
        validate_guardrail_regexes([RegexFilter(f"R{i}", "a", "") for i in range(31)])


def test_invalid_regex_rejected() -> None:
    with pytest.raises(ValueError, match="compile"):
        validate_guardrail_regexes([RegexFilter("BAD", "[", "")])


@pytest.mark.claim("C48")
def test_cwl_parentheses_rejected() -> None:
    with pytest.raises(ValueError, match="parentheses"):
        validate_cwl_identifiers([CwlIdentifier("X", "(a)")])


@pytest.mark.claim("C48")
def test_cwl_length_limit() -> None:
    validate_cwl_identifiers([CwlIdentifier("OK", "a" * 200)])
    with pytest.raises(ValueError, match="200"):
        validate_cwl_identifiers([CwlIdentifier("LONG", "a" * 201)])


@pytest.mark.claim("C48")
def test_cwl_count_limit() -> None:
    validate_cwl_identifiers([CwlIdentifier(f"I{i}", "a") for i in range(10)])
    with pytest.raises(ValueError, match="10"):
        validate_cwl_identifiers([CwlIdentifier(f"I{i}", "a") for i in range(11)])


@pytest.mark.claim("C52")
def test_global_model_id_rejected() -> None:
    with pytest.raises(ValueError, match="global"):
        validate_model_id("global.anthropic.claude-haiku-4-5-20251001-v1:0")


@pytest.mark.claim("C41")
def test_in_model_id_accepted() -> None:
    validate_model_id("in.anthropic.claude-haiku-4-5-20251001-v1:0")


def test_other_model_id_warns() -> None:
    with pytest.warns(UserWarning):
        validate_model_id("apac.anthropic.claude-haiku-4-5-20251001-v1:0")
