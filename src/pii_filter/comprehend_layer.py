"""Amazon Comprehend second check for Latin-script text.

Amazon Comprehend PII detection supports ``en`` and ``es``. This layer runs only for
Latin-script text (English and Hinglish) and always calls Comprehend in ap-south-1,
regardless of which Region serves inference.
"""

from __future__ import annotations

from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from pii_filter.safe_logging import log_event
from pii_filter.script import DEFAULT_THRESHOLD, is_latin_script
from pii_filter.settings import COMPREHEND_MAX_BYTES, SOURCE_REGION

_SKIPPABLE_ERRORS = {"TextSizeLimitExceededException", "UnsupportedLanguageException"}


def make_client() -> Any:
    """Create an Amazon Comprehend client pinned to ap-south-1."""
    return boto3.client(
        "comprehend",
        region_name=SOURCE_REGION,
        config=Config(retries={"max_attempts": 4, "mode": "standard"}),
    )


def redact_with_comprehend(
    client: Any,
    text: str,
    min_score: float = 0.8,
    threshold: float = DEFAULT_THRESHOLD,
) -> tuple[str, list[str]]:
    """Redact PII spans that Amazon Comprehend finds, replacing each with ``[TYPE]``.

    Returns the redacted text and the entity type names. Non-Latin text, text over the
    synchronous size limit, and unsupported input are returned unchanged.
    """
    if not text or not is_latin_script(text, threshold):
        return text, []
    if len(text.encode("utf-8")) > COMPREHEND_MAX_BYTES:
        log_event("comprehend_skipped", errorType="InputTooLarge")
        return text, []
    try:
        labels = client.contains_pii_entities(Text=text, LanguageCode="en").get("Labels", [])
        if not any(label.get("Score", 0.0) >= min_score for label in labels):
            return text, []
        entities = client.detect_pii_entities(Text=text, LanguageCode="en").get("Entities", [])
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code in _SKIPPABLE_ERRORS:
            log_event("comprehend_skipped", errorType=code)
            return text, []
        raise

    kept = [e for e in entities if e.get("Score", 0.0) >= min_score]
    redacted = text
    next_start = len(text) + 1
    # Replace from the end so earlier offsets stay valid; skip overlapping spans.
    for entity in sorted(kept, key=lambda e: e["BeginOffset"], reverse=True):
        start, end = entity["BeginOffset"], entity["EndOffset"]
        if end > next_start:
            continue
        redacted = f"{redacted[:start]}[{entity['Type']}]{redacted[end:]}"
        next_start = start
    types = sorted({e["Type"] for e in kept})
    return redacted, types
