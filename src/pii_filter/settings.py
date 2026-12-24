"""Runtime settings read from AWS Lambda environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass

SOURCE_REGION = "ap-south-1"
DEFAULT_MODEL_ID = "in.anthropic.claude-haiku-4-5-20251001-v1:0"
# Amazon Comprehend sync APIs accept up to 100 KB of UTF-8 text for each document.
COMPREHEND_MAX_BYTES = 100_000


def _env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    """Values the request flow needs."""

    model_id: str
    guardrail_id: str
    guardrail_version: str
    enable_comprehend: bool
    comprehend_min_score: float
    latin_script_threshold: float
    check_digit_validator: bool
    aadhaar_checksum: str
    tool_chunk_chars: int
    trace: str
    allow_debug_trace: bool
    enable_iam_test_hook: bool
    max_message_chars: int


def load_settings() -> Settings:
    """Read :class:`Settings` from the environment."""
    return Settings(
        model_id=os.environ.get("MODEL_ID", DEFAULT_MODEL_ID),
        guardrail_id=os.environ.get("GUARDRAIL_ID", ""),
        guardrail_version=os.environ.get("GUARDRAIL_VERSION", ""),
        enable_comprehend=_env_bool("ENABLE_COMPREHEND", True),
        comprehend_min_score=float(os.environ.get("COMPREHEND_MIN_SCORE", "0.8")),
        latin_script_threshold=float(os.environ.get("LATIN_SCRIPT_THRESHOLD", "0.8")),
        check_digit_validator=os.environ.get("CHECK_DIGIT_VALIDATOR", "off").lower() == "on",
        aadhaar_checksum=os.environ.get("AADHAAR_CHECKSUM", "verhoeff"),
        tool_chunk_chars=int(os.environ.get("TOOL_CHUNK_CHARS", "20000")),
        trace=os.environ.get("TRACE", "disabled"),
        allow_debug_trace=_env_bool("ALLOW_DEBUG_TRACE", False),
        enable_iam_test_hook=_env_bool("ENABLE_IAM_TEST_HOOK", False),
        max_message_chars=int(os.environ.get("MAX_MESSAGE_CHARS", "8000")),
    )
