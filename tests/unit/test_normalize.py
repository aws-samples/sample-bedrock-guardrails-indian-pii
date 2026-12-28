"""Digit normalization tests (R7.1-R7.3, C34)."""

from __future__ import annotations

import unicodedata

import pytest
from hypothesis import given
from hypothesis import strategies as st

from pii_filter.normalize import normalize_digits
from tests.conftest import FIXTURES


# The post's snippet, embedded verbatim, for the parity test.
def post_normalize_digits(text: str) -> str:
    """Convert decimal digits in any script (for example, Devanagari) to ASCII."""
    return "".join(
        str(unicodedata.decimal(c)) if not c.isascii() and unicodedata.decimal(c, None) is not None else c
        for c in text)


SENTENCES = FIXTURES["indian_digit_sentences"]
DIGITS = FIXTURES["indian_digits"]


@pytest.mark.claim("C34")
def test_hindi_sentence() -> None:
    assert normalize_digits(SENTENCES["hindi_aadhaar"]) == SENTENCES["hindi_aadhaar_normalized"]


@pytest.mark.claim("C34")
def test_bengali_phone() -> None:
    assert normalize_digits(DIGITS["bengali_phone"]) == "98765 43210"


@pytest.mark.claim("C34")
def test_tamil_aadhaar() -> None:
    assert normalize_digits(DIGITS["tamil_aadhaar"]) == FIXTURES["aadhaar"]["spaced"]


@pytest.mark.claim("C34")
def test_ascii_unchanged() -> None:
    text = "My PAN is ABCPE1234F and phone +91 98765 43210."
    assert normalize_digits(text) == text


@pytest.mark.claim("C34")
@pytest.mark.parametrize("char", ["\u00b2", "\u00bd", "\u0bf0"], ids=["superscript_two", "one_half", "tamil_ten"])  # superscript two, one half, Tamil ten
def test_non_decimal_unchanged(char: str) -> None:
    assert normalize_digits(char) == char


@pytest.mark.claim("C34")
def test_length_preserved() -> None:
    for value in DIGITS.values():
        assert len(normalize_digits(value)) == len(value)


CORPUS = [
    "२३४५ ६७८९ ०१२३",  # Devanagari
    "২৩৪৫ ৬৭৮৯ ০১২৩",  # Bengali
    "௨௩௪௫ ௬௭௮௯ ௦௧௨௩",  # Tamil
    "੨੩੪੫ ੬੭੮੯ ੦੧੨੩",  # Gurmukhi
    "૨૩૪૫ ૬૭૮૯ ૦૧૨૩",  # Gujarati
    "౨౩౪౫ ౬౭౮౯ ౦౧౨౩",  # Telugu
    "೨೩೪೫ ೬೭೮೯ ೦೧೨೩",  # Kannada
    "൨൩൪൫ ൬൭൮൯ ൦൧൨൩",  # Malayalam
    "2345 6789 0123",  # ASCII
]


@pytest.mark.claim("C34")
@pytest.mark.parametrize("text", CORPUS, ids=["devanagari", "bengali", "tamil", "gurmukhi", "gujarati", "telugu", "kannada", "malayalam", "ascii"])
def test_parity_with_post_snippet(text: str) -> None:
    assert normalize_digits(text) == post_normalize_digits(text)
    assert normalize_digits(text) == "2345 6789 0123"


@pytest.mark.claim("C34")
@given(st.text())
def test_property_no_non_ascii_decimals(text: str) -> None:
    out = normalize_digits(text)
    assert out == post_normalize_digits(text)
    assert not any(not c.isascii() and unicodedata.decimal(c, None) is not None for c in out)
    for original, converted in zip(text, out):
        if original.isascii() or unicodedata.decimal(original, None) is None:
            assert original == converted
