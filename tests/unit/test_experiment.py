"""The C31 experiment records each guardrail before polling, so cleanup always sees it (R7.6)."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "experiments" / "devanagari_regex.py"
spec = importlib.util.spec_from_file_location("devanagari_regex", SCRIPT)
experiment = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(experiment)


class _SlowBedrock:
    def create_guardrail(self, **_kwargs: object) -> dict:
        return {"guardrailId": "gr-slow"}

    def get_guardrail(self, guardrailIdentifier: str) -> dict:
        return {"status": "CREATING"}


def test_timeout_still_records_guardrail(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(experiment.time, "sleep", lambda _s: None)
    created: list[str] = []
    with pytest.raises(TimeoutError):
        experiment.create(_SlowBedrock(), experiment.WITH_BOUNDARY, created)
    assert created == ["gr-slow"]
