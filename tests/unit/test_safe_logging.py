"""Safe logging tests (R8.8, C58)."""

from __future__ import annotations

import logging

import pytest

from pii_filter.safe_logging import get_logger, log_event
from tests.conftest import FIXTURES

PAN = FIXTURES["pan"]["upper"]


@pytest.mark.claim("C58")
def test_payload_extra_is_dropped(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="pii_filter")
    logger = get_logger()
    logger.info("tool result", extra={"toolResult": PAN})
    logger.info("trace", extra={"trace": {"match": PAN}})
    assert PAN not in caplog.text
    assert "tool result" not in caplog.text


@pytest.mark.claim("C58")
def test_log_event_allowlist(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="pii_filter")
    logged = log_event("x", requestId="r-1", text=PAN, assessments=[{"match": PAN}], masking="unknown")
    assert PAN not in caplog.text
    assert logged["requestId"] == "r-1"
    assert logged["droppedFields"] == ["assessments", "text"]
    assert "r-1" in caplog.text
