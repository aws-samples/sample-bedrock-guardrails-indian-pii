"""The SigV4 example accepts only https:// API Gateway URLs (Holmes B310)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "examples"))

from invoke_api import invoke, validate_url  # noqa: E402


def test_accepts_execute_api_url() -> None:
    validate_url("https://abc123.execute-api.ap-south-1.amazonaws.com/v1/chat")


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "http://abc123.execute-api.ap-south-1.amazonaws.com/v1/chat",
        "ftp://abc123.execute-api.ap-south-1.amazonaws.com/v1/chat",
        "https://example.com/v1/chat",
        "https://execute-api.ap-south-1.amazonaws.com.attacker.example/v1/chat",
    ],
    ids=["file", "http", "ftp", "other_host", "lookalike_host"],
)
def test_rejects_other_urls(url: str) -> None:
    with pytest.raises(ValueError):
        validate_url(url)


def test_invoke_validates_before_opening() -> None:
    with pytest.raises(ValueError):
        invoke("file:///etc/passwd", {"message": "hi"})
