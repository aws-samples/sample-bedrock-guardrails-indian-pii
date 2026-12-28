"""Built-in entities and payment identifiers (C14, C15, C17, C18)."""

from __future__ import annotations

import pytest

from tests.conftest import FIXTURES

pytestmark = pytest.mark.integration

ENGLISH = FIXTURES["english_sample"]
REFUND = FIXTURES["refund_sample"]


@pytest.mark.observational
@pytest.mark.claim("C14")
def test_english_sample_exact_output(guardrail, apply, observe) -> None:
    result = apply(*guardrail, ENGLISH["input"])
    observe("output", result.text)
    assert result.text == ENGLISH["expected_output"]


@pytest.mark.observational
@pytest.mark.claim("C15")
def test_email_double_label(guardrail, apply, observe) -> None:
    result = apply(*guardrail, f"Email {FIXTURES['email']} today")
    observe("output", result.text)
    assert "{EMAIL}{IN_UPI_ID}" in result.text


@pytest.mark.claim("C12")
@pytest.mark.claim("C17")
def test_refund_sample(guardrail, apply, observe) -> None:
    result = apply(*guardrail, REFUND["input"])
    observe("output", result.text)
    assert result.text == "Send the refund to UPI ID {IN_UPI_ID} or to account {IN_AADHAAR}, IFSC {IN_IFSC}."


def _type_at(entities: list[dict], text: str, value: str) -> tuple[str | None, float | None]:
    start = text.index(value)
    end = start + len(value)
    for entity in entities:
        if entity["BeginOffset"] < end and entity["EndOffset"] > start:
            return entity["Type"], round(entity["Score"], 2)
    return None, None


@pytest.mark.observational
@pytest.mark.claim("C18")
def test_comprehend_on_refund_sample(comprehend, observe) -> None:
    entities = comprehend.detect_pii_entities(Text=REFUND["input"], LanguageCode="en")["Entities"]
    types = sorted({e["Type"] for e in entities})
    upi_type, upi_score = _type_at(entities, REFUND["input"], REFUND["upi"])
    ifsc_type, ifsc_score = _type_at(entities, REFUND["input"], REFUND["ifsc"])
    observe("types", types)
    observe("upi", f"{upi_type} {upi_score}")
    observe("ifsc", f"{ifsc_type} {ifsc_score}")
    assert "BANK_ACCOUNT_NUMBER" in types
    assert upi_type == "EMAIL"
    assert ifsc_type == "SWIFT_CODE" and ifsc_score is not None and ifsc_score < 0.5
