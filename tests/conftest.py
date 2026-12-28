"""Shared pytest configuration: claim markers, integration opt-in, and fixture data."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest
import yaml

DATA_DIR = Path(__file__).parent / "data"


def load_yaml(name: str) -> Any:
    """Load a YAML file from ``tests/data``."""
    return yaml.safe_load((DATA_DIR / name).read_text(encoding="utf-8"))


FIXTURES = load_yaml("fixtures.yaml")


def _flatten(value: Any, prefix: str = "") -> dict[str, str]:
    """Flatten nested fixture values to ``{dotted.key: value}``."""
    flat: dict[str, str] = {}
    if isinstance(value, dict):
        for key, item in value.items():
            flat.update(_flatten(item, f"{prefix}{key}."))
    elif isinstance(value, str):
        flat[prefix.rstrip(".")] = value
    return flat


_IDENTIFIER_KEYS = (
    "pan.", "aadhaar.", "vid", "test_card", "phone", "email", "indian_digits.",
    "refund_sample.upi", "refund_sample.account", "refund_sample.ifsc",
)
_FIXTURE_VALUES = sorted(
    ((v, k) for k, v in _flatten(FIXTURES).items() if k.startswith(_IDENTIFIER_KEYS)),
    key=lambda pair: -len(pair[0]),
)


def redact_fixture_values(text: str) -> str:
    """Replace synthetic identifier values with ``<fixture:key>`` tokens for reports."""
    for value, key in _FIXTURE_VALUES:
        text = text.replace(value, f"<fixture:{key}>")
    return text


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Skip integration tests unless ``RUN_INTEGRATION=1``."""
    if os.environ.get("RUN_INTEGRATION") == "1":
        return
    skip = pytest.mark.skip(reason="integration test: set RUN_INTEGRATION=1 to run")
    for item in items:
        if "integration" in item.keywords:
            item.add_marker(skip)


@pytest.hookimpl(optionalhook=True)
def pytest_json_runtest_metadata(item: pytest.Item, call: pytest.CallInfo) -> dict[str, Any]:
    """Add claim IDs and recorded observations to the pytest-json-report output."""
    if call.when != "call":
        return {}
    claims = [m.args[0] for m in item.iter_markers(name="claim") if m.args]
    observed = {k: v for k, v in getattr(item, "user_properties", [])}
    return {
        "claims": claims,
        "observational": item.get_closest_marker("observational") is not None,
        "observed": observed,
    }


@pytest.fixture(scope="session")
def fixtures() -> dict[str, Any]:
    """Synthetic values from ``tests/data/fixtures.yaml``."""
    return FIXTURES
