"""Logging that refuses payload fields.

Prompts, responses, tool payloads, guardrail traces, and ApplyGuardrail assessments hold
original personal data values. The helpers here only emit allowlisted metadata: request
IDs, timings, guardrail action values, and entity type names.
"""

from __future__ import annotations

import json
import logging
from typing import Any

LOGGER_NAME = "pii_filter"

BLOCKED_FIELDS = frozenset(
    {"text", "prompt", "messages", "output", "trace", "assessments", "toolResult", "content"}
)
ALLOWED_FIELDS = frozenset(
    {
        "requestId",
        "durationMs",
        "guardrailAction",
        "entityTypes",
        "stopReason",
        "chunks",
        "masking",
        "errorType",
        "iterations",
        "count",
    }
)


class PayloadFilter(logging.Filter):
    """Drop any log record that carries a payload field in ``extra``."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Return False for records with a blocked attribute."""
        return not any(hasattr(record, name) for name in BLOCKED_FIELDS)


def get_logger() -> logging.Logger:
    """Return the package logger with :class:`PayloadFilter` attached once."""
    logger = logging.getLogger(LOGGER_NAME)
    if not any(isinstance(f, PayloadFilter) for f in logger.filters):
        logger.addFilter(PayloadFilter())
    if logger.level == logging.NOTSET:
        logger.setLevel(logging.INFO)
    return logger


def log_event(event_name: str, **fields: Any) -> dict[str, Any]:
    """Log ``event_name`` with allowlisted fields only and return what was logged.

    Fields outside the allowlist are dropped, and their names are recorded in
    ``droppedFields`` so the omission is visible without exposing values.
    """
    safe: dict[str, Any] = {"event": event_name}
    dropped: list[str] = []
    for key, value in fields.items():
        if key in ALLOWED_FIELDS:
            safe[key] = value
        else:
            dropped.append(key)
    if dropped:
        safe["droppedFields"] = sorted(dropped)
    get_logger().info(json.dumps(safe, default=str))
    return safe
