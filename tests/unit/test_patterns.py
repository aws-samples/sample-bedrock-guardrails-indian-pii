"""Local ``re`` checks for the regex patterns (R3.1, R3.2, R1.12, R5.3).

The Guardrails engine can differ from Python ``re``, so the integration tests repeat the
same cases through ApplyGuardrail.
"""

from __future__ import annotations

import re

import pytest

from pii_filter.patterns import load_patterns
from tests.conftest import FIXTURES

# The post's literal patterns. patterns.yaml must resolve to exactly these.
POST_PATTERNS = {
    "IN_AADHAAR": r"\b[2-9][0-9]{3}(?:[ -]?[0-9]{4}){2}\b",
    "IN_VID": r"\b[0-9]{4}(?:[ -]?[0-9]{4}){3}\b",
    "IN_PAN": r"\b[A-Za-z]{5}[0-9]{4}[A-Za-z]\b",
    "IN_IFSC": r"\b[A-Za-z]{4}0[A-Za-z0-9]{6}\b",
    "IN_UPI_ID": r"\b[A-Za-z0-9._-]{2,256}@[A-Za-z]{2,64}\b",
}
POST_CWL = {
    "InAadhaar": "[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}",
    "InVid": "[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{4}",
    "InPan": "[A-Za-z]{5}[0-9]{4}[A-Za-z]",
}


def _rx(name: str, **kwargs: object) -> re.Pattern[str]:
    return re.compile(load_patterns(**kwargs).regex_by_name(name).pattern)  # type: ignore[arg-type]


@pytest.mark.claim("C03")
def test_patterns_match_post_exactly() -> None:
    patterns = load_patterns()
    assert patterns.entities == ["NAME", "PHONE", "EMAIL", "ADDRESS", "AGE"]
    assert [r.name for r in patterns.regexes] == list(POST_PATTERNS)
    assert {r.name: r.pattern for r in patterns.regexes} == POST_PATTERNS
    assert {c.name: c.regex for c in patterns.cwl_identifiers} == POST_CWL


@pytest.mark.claim("C06")
@pytest.mark.parametrize("key", ["spaced", "unspaced", "hyphenated"])
def test_aadhaar_matches(key: str) -> None:
    value = FIXTURES["aadhaar"][key]
    assert _rx("IN_AADHAAR").search(f"Aadhaar {value} here").group(0) == value


@pytest.mark.claim("C06")
@pytest.mark.parametrize("value", [FIXTURES["aadhaar"]["leading_one"], FIXTURES["aadhaar"]["thirteen_digits"], FIXTURES["phone"]],
                         ids=["leading_one", "thirteen_digits", "phone"])
def test_aadhaar_does_not_match(value: str) -> None:
    assert _rx("IN_AADHAAR").search(f"Number {value} here") is None


@pytest.mark.claim("C08")
@pytest.mark.parametrize("value", [FIXTURES["pan"]["upper"], FIXTURES["pan"]["lower"]], ids=["upper", "lower"])
def test_pan_matches_both_cases(value: str) -> None:
    assert _rx("IN_PAN").search(f"PAN {value}.").group(0) == value


def test_vid_matches_spaced_vid() -> None:
    assert _rx("IN_VID").search(f"VID {FIXTURES['vid']}").group(0) == FIXTURES["vid"]


def test_ifsc_and_upi_match_refund_sample() -> None:
    sample = FIXTURES["refund_sample"]
    assert _rx("IN_IFSC").search(sample["input"]).group(0) == sample["ifsc"]
    assert _rx("IN_UPI_ID").search(sample["input"]).group(0) == sample["upi"]


@pytest.mark.claim("C12")
def test_bank_account_collides_with_aadhaar_locally() -> None:
    account = FIXTURES["refund_sample"]["account"]
    assert _rx("IN_AADHAAR").search(account).group(0) == account


@pytest.mark.claim("C13")
def test_card_matches_aadhaar_and_vid_locally() -> None:
    card = FIXTURES["test_card"]
    assert _rx("IN_AADHAAR").search(card) is not None
    assert _rx("IN_VID").search(card).group(0) == card


@pytest.mark.claim("C07")
def test_strict_and_relaxed_first_digit() -> None:
    leading_one = FIXTURES["aadhaar"]["leading_one"]
    assert load_patterns("strict").regex_by_name("IN_AADHAAR").pattern.startswith(r"\b[2-9]")
    assert load_patterns("relaxed").regex_by_name("IN_AADHAAR").pattern.startswith(r"\b[0-9]")
    assert _rx("IN_AADHAAR", aadhaar_first_digit="strict").search(leading_one) is None
    assert _rx("IN_AADHAAR", aadhaar_first_digit="relaxed").search(leading_one) is not None


def test_unknown_first_digit_rejected() -> None:
    with pytest.raises(ValueError):
        load_patterns("loose")


@pytest.mark.claim("C16")
def test_restricted_upi_skips_email_but_keeps_upi() -> None:
    rx = _rx("IN_UPI_ID", use_restricted_upi=True)
    assert rx.search(FIXTURES["email"]) is None
    assert rx.search(FIXTURES["refund_sample"]["input"]).group(0) == FIXTURES["refund_sample"]["upi"]


def test_default_upi_matches_email() -> None:
    assert _rx("IN_UPI_ID").search(FIXTURES["email"]) is not None
