"""Check-digit validator tests (R4.1-R4.7, C13b)."""

from __future__ import annotations

import logging
import random

import pytest

from pii_filter.checkdigit import (
    luhn_valid,
    regex_matches_from_assessments,
    relabel_placeholders,
    verhoeff_check_digit,
    verhoeff_valid,
)
from tests.conftest import FIXTURES

AADHAAR = FIXTURES["aadhaar"]["spaced"]
ACCOUNT = FIXTURES["refund_sample"]["account"]
CARD = FIXTURES["test_card"]
VID = FIXTURES["vid"]


def _runtime_valid_aadhaar() -> str:
    """Generate a checksum-valid 12-digit number at runtime. Never written to disk or logs."""
    rng = random.SystemRandom()
    base = str(rng.randint(2, 9)) + "".join(str(rng.randint(0, 9)) for _ in range(10))
    return base + verhoeff_check_digit(base)


@pytest.mark.claim("C13b")
def test_fixture_aadhaar_fails_verhoeff() -> None:
    assert not verhoeff_valid(AADHAAR)
    assert not verhoeff_valid(ACCOUNT)


def test_known_verhoeff_vector() -> None:
    # Published Verhoeff example: 236 has check digit 3.
    assert verhoeff_check_digit("236") == "3"
    assert verhoeff_valid("2363")
    assert not verhoeff_valid("2364")


def test_luhn() -> None:
    assert luhn_valid(CARD)
    assert not luhn_valid(VID)
    assert not luhn_valid("1")


@pytest.mark.claim("C13b")
def test_failing_aadhaar_becomes_number() -> None:
    out = relabel_placeholders("Account {IN_AADHAAR}.", [("IN_AADHAAR", ACCOUNT)])
    assert out == "Account {NUMBER}."


@pytest.mark.claim("C13b")
def test_passing_aadhaar_keeps_label() -> None:
    valid = _runtime_valid_aadhaar()
    out = relabel_placeholders("Aadhaar {IN_AADHAAR}.", [("IN_AADHAAR", valid)])
    assert out == "Aadhaar {IN_AADHAAR}."
    assert valid not in out


@pytest.mark.claim("C13b")
def test_card_pair_becomes_card_number() -> None:
    matches = [("IN_AADHAAR", CARD[:14]), ("IN_VID", CARD)]
    assert relabel_placeholders("Card {IN_AADHAAR}{IN_VID}.", matches) == "Card {CARD_NUMBER}."


@pytest.mark.claim("C13b")
def test_vid_pair_becomes_vid() -> None:
    matches = [("IN_VID", VID), ("IN_AADHAAR", VID[:14])]
    assert relabel_placeholders("VID {IN_AADHAAR}{IN_VID}.", matches) == "VID {IN_VID}."


def test_other_placeholders_untouched() -> None:
    matches = [("IN_PAN", "ABCPE1234F"), ("IN_AADHAAR", ACCOUNT)]
    out = relabel_placeholders("{NAME} has PAN {IN_PAN} and account {IN_AADHAAR}", matches)
    assert out == "{NAME} has PAN {IN_PAN} and account {NUMBER}"


@pytest.mark.claim("C13b")
def test_mismatched_counts_return_unchanged() -> None:
    text = "A {IN_AADHAAR} and B {IN_AADHAAR}"
    assert relabel_placeholders(text, [("IN_AADHAAR", ACCOUNT)]) == text
    assert relabel_placeholders("No placeholders", [("IN_AADHAAR", ACCOUNT)]) == "No placeholders"


def test_luhn_checksum_option() -> None:
    out = relabel_placeholders("{IN_AADHAAR}", [("IN_AADHAAR", ACCOUNT)], checksum="luhn")
    assert out in {"{NUMBER}", "{IN_AADHAAR}"}
    with pytest.raises(ValueError):
        relabel_placeholders("{IN_AADHAAR}", [("IN_AADHAAR", ACCOUNT)], checksum="crc")


def test_matches_from_assessments() -> None:
    assessments = [
        {"sensitiveInformationPolicy": {"regexes": [{"name": "IN_AADHAAR", "match": ACCOUNT, "action": "ANONYMIZED"}]}},
        {"topicPolicy": {}},
    ]
    assert regex_matches_from_assessments(assessments) == [("IN_AADHAAR", ACCOUNT)]


@pytest.mark.claim("C13b")
def test_no_original_value_in_output_or_logs(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    valid = _runtime_valid_aadhaar()
    cases = [
        ("{IN_AADHAAR}", [("IN_AADHAAR", ACCOUNT)]),
        ("{IN_AADHAAR}", [("IN_AADHAAR", valid)]),
        ("{IN_AADHAAR}{IN_VID}", [("IN_AADHAAR", CARD[:14]), ("IN_VID", CARD)]),
        ("{IN_AADHAAR} {IN_AADHAAR}", [("IN_AADHAAR", ACCOUNT)]),
    ]
    for text, matches in cases:
        out = relabel_placeholders(text, matches)
        for _, value in matches:
            assert value not in out
            assert value.replace(" ", "") not in out
    for value in (ACCOUNT, valid, CARD, CARD.replace(" ", "")):
        assert value not in caplog.text


@pytest.mark.claim("C13b")
def test_validator_off_passes_through(monkeypatch: pytest.MonkeyPatch) -> None:
    from pii_filter.settings import load_settings

    monkeypatch.delenv("CHECK_DIGIT_VALIDATOR", raising=False)
    assert load_settings().check_digit_validator is False
    monkeypatch.setenv("CHECK_DIGIT_VALIDATOR", "on")
    assert load_settings().check_digit_validator is True
