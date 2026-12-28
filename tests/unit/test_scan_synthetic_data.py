"""Synthetic data scan tests (R12.5, C59)."""

from __future__ import annotations

import importlib.util
import random
from pathlib import Path

import pytest

from pii_filter.checkdigit import verhoeff_check_digit
from tests.conftest import FIXTURES

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "scan_synthetic_data.py"
spec = importlib.util.spec_from_file_location("scan_synthetic_data", SCRIPT)
scan = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(scan)


def _valid() -> str:
    rng = random.SystemRandom()
    base = str(rng.randint(2, 9)) + "".join(str(rng.randint(0, 9)) for _ in range(10))
    return base + verhoeff_check_digit(base)


@pytest.mark.claim("C59")
def test_fixtures_pass_scan() -> None:
    text = (Path(__file__).resolve().parents[1] / "data" / "fixtures.yaml").read_text(encoding="utf-8")
    assert scan.scan_text(text) == []


@pytest.mark.claim("C59")
def test_checksum_valid_number_is_flagged() -> None:
    value = _valid()
    spaced = f"{value[:4]} {value[4:8]} {value[8:]}"
    assert scan.scan_text(f"ok line\nAadhaar {spaced}\n") == [2]
    assert scan.scan_text(f"id={value}") == [1]


@pytest.mark.claim("C59")
def test_repository_is_clean() -> None:
    assert scan.main([]) == 0


def test_fixture_values_fail_checksum() -> None:
    assert scan.scan_text(FIXTURES["aadhaar"]["spaced"]) == []
