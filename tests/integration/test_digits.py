"""Indian-script digits against the deployed guardrail (C30, C32, C33)."""

from __future__ import annotations

import pytest

from pii_filter import tool_guard
from pii_filter.normalize import normalize_digits
from tests.conftest import FIXTURES

pytestmark = pytest.mark.integration

SENTENCES = FIXTURES["indian_digit_sentences"]


@pytest.mark.observational
@pytest.mark.claim("C30")
def test_unnormalized_devanagari_aadhaar_not_matched(guardrail, apply, observe) -> None:
    result = apply(*guardrail, SENTENCES["hindi_aadhaar"])
    observe("regex_names", result.regex_names)
    assert "IN_AADHAAR" not in result.regex_names


@pytest.mark.claim("C33")
@pytest.mark.parametrize("key", ["hindi_aadhaar", "bengali_aadhaar", "tamil_aadhaar"])
def test_normalized_aadhaar_masked(guardrail, apply, observe, key: str) -> None:
    result = apply(*guardrail, normalize_digits(SENTENCES[key]))
    observe("output", result.text)
    assert "{IN_AADHAAR}" in result.text


@pytest.mark.claim("C33")
def test_normalized_thirteen_digits_not_matched(guardrail, apply, observe) -> None:
    text = normalize_digits(SENTENCES["hindi_thirteen"])
    result = apply(*guardrail, text)
    observe("regex_names", result.regex_names)
    assert "IN_AADHAAR" not in result.regex_names
    assert "IN_VID" not in result.regex_names


@pytest.mark.claim("C33")
@pytest.mark.parametrize("key", ["hindi_aadhaar", "bengali_aadhaar", "tamil_aadhaar"])
def test_model_output_with_indian_digits_is_masked(guardrail, observe, key: str) -> None:
    """A model response with Indian-script digits is normalized and re-checked."""
    gid, version = guardrail
    tool_guard.configure(gid, version, tool_guard.TOOL_CHUNK_CHARS)
    masked = tool_guard.mask_model_output(SENTENCES[key])
    observe("output", masked)
    assert "{IN_AADHAAR}" in masked


@pytest.mark.observational
@pytest.mark.claim("C32")
def test_builtin_phone_masks_devanagari_digits(guardrail, apply, observe) -> None:
    result = apply(*guardrail, SENTENCES["hindi_phone"])
    observe("output", result.text)
    assert "{PHONE}" in result.text
