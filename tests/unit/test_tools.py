"""Sample tool tests (R9.3)."""

from __future__ import annotations

import json

from pii_filter.checkdigit import verhoeff_valid
from pii_filter.tools import SYNTHETIC_CUSTOMERS, TOOL_SPEC, lookup_customer, run_tool
from tests.conftest import FIXTURES


def test_record_matches_fixtures() -> None:
    assert SYNTHETIC_CUSTOMERS == FIXTURES["customer_record"]


def test_lookup_returns_synthetic_record() -> None:
    record = json.loads(lookup_customer("C-1001"))
    assert record["pan"] == FIXTURES["pan"]["upper"]
    assert not verhoeff_valid(record["aadhaar"])


def test_unknown_customer_and_tool() -> None:
    assert "error" in json.loads(lookup_customer("nope"))
    assert "error" in json.loads(run_tool("other", {}))


def test_tool_spec_name() -> None:
    assert TOOL_SPEC["toolSpec"]["name"] == "lookup_customer"
