"""Regex behavior through ApplyGuardrail (C04, C06, C08, C09, C12, C13)."""

from __future__ import annotations

import re

import pytest

from tests.conftest import FIXTURES
from tests.integration.conftest import MASK

pytestmark = pytest.mark.integration

AADHAAR = FIXTURES["aadhaar"]
AADHAAR_PATTERN = r"\b[2-9][0-9]{3}(?:[ -]?[0-9]{4}){2}\b"


@pytest.mark.observational
@pytest.mark.claim("C04")
def test_missing_fields_masks_nothing(temp_guardrail, apply, observe) -> None:
    gid = temp_guardrail({"regexesConfig": [{"name": "IN_AADHAAR", "pattern": AADHAAR_PATTERN, "action": "ANONYMIZE"}]})
    result = apply(gid, "DRAFT", f"Aadhaar {AADHAAR['spaced']}")
    observe("action", result.action)
    observe("output", result.text)
    assert result.action == "NONE"


@pytest.mark.claim("C06")
@pytest.mark.parametrize("key", ["spaced", "unspaced", "hyphenated"])
def test_aadhaar_forms_masked(guardrail, apply, observe, key: str) -> None:
    result = apply(*guardrail, f"Aadhaar {AADHAAR[key]} on file")
    observe("output", result.text)
    assert result.text == "Aadhaar {IN_AADHAAR} on file"


@pytest.mark.claim("C06")
@pytest.mark.parametrize("value", [AADHAAR["leading_one"], AADHAAR["thirteen_digits"], FIXTURES["phone"]],
                         ids=["leading_one", "thirteen_digits", "phone"])
def test_aadhaar_non_matches(guardrail, apply, observe, value: str) -> None:
    result = apply(*guardrail, f"Number {value} on file")
    observe("output", result.text)
    assert "IN_AADHAAR" not in result.regex_names


@pytest.mark.claim("C08")
@pytest.mark.parametrize("value", [FIXTURES["pan"]["upper"], FIXTURES["pan"]["lower"]], ids=["upper", "lower"])
def test_pan_both_cases(guardrail, apply, observe, value: str) -> None:
    result = apply(*guardrail, f"PAN {value} on file")
    observe("output", result.text)
    assert result.text == "PAN {IN_PAN} on file"


@pytest.mark.observational
@pytest.mark.claim("C09")
def test_word_boundaries(temp_guardrail, guardrail, apply, observe) -> None:
    no_boundary = AADHAAR_PATTERN.replace(r"\b", "")
    gid = temp_guardrail({"regexesConfig": [{"name": "IN_AADHAAR", "pattern": no_boundary, **MASK}]})
    text = f"Order {AADHAAR['thirteen_digits']} shipped"
    without = apply(gid, "DRAFT", text)
    with_boundary = apply(*guardrail, text)
    observe("without_boundary", without.text)
    observe("with_boundary", with_boundary.text)
    assert "{IN_AADHAAR}" in without.text
    assert re.search(r"[0-9]", without.text.replace("{IN_AADHAAR}", "")), "expected an exposed digit"
    assert "IN_AADHAAR" not in with_boundary.regex_names


@pytest.mark.observational
@pytest.mark.claim("C12")
def test_bank_account_labeled_aadhaar(guardrail, apply, observe) -> None:
    result = apply(*guardrail, f"Account {FIXTURES['refund_sample']['account']} please")
    observe("output", result.text)
    assert result.text == "Account {IN_AADHAAR} please"


@pytest.mark.observational
@pytest.mark.claim("C13")
def test_card_double_label(guardrail, apply, observe) -> None:
    result = apply(*guardrail, f"Card {FIXTURES['test_card']} please")
    observe("output", result.text)
    assert "{IN_AADHAAR}{IN_VID}" in result.text
