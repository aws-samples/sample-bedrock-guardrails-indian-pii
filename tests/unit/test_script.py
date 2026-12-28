"""Script heuristic tests (R8.3, C26, C35)."""

from __future__ import annotations

import pytest

from pii_filter.script import is_latin_script
from tests.conftest import FIXTURES, load_yaml

SAMPLES = load_yaml("language_templates.yaml")["comprehend_samples"]


@pytest.mark.claim("C26")
def test_english_is_latin() -> None:
    assert is_latin_script(FIXTURES["english_sample"]["input"])


@pytest.mark.claim("C35")
def test_hinglish_is_latin() -> None:
    assert is_latin_script(SAMPLES["hinglish"])


@pytest.mark.claim("C26")
@pytest.mark.parametrize("text", [SAMPLES["hindi"], SAMPLES["tamil"], FIXTURES["indian_digit_sentences"]["bengali_aadhaar"]],
                         ids=["hindi", "tamil", "bengali"])
def test_indian_scripts_are_not_latin(text: str) -> None:
    assert not is_latin_script(text)


def test_no_letters_counts_as_latin() -> None:
    assert is_latin_script("2345 6789 0123 !!")
    assert is_latin_script("")


def test_threshold_is_configurable() -> None:
    mixed = "abc मन"  # 3 ASCII letters out of 5 letters (0.6)
    assert is_latin_script(mixed, threshold=0.5)
    assert not is_latin_script(mixed, threshold=0.8)
