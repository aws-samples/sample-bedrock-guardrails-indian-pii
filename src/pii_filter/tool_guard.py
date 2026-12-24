"""Mask tool results with the ApplyGuardrail API before they go back to the model.

The guardrail in a Converse call evaluates text and ``guardContent`` blocks. Tool
results are outside that scope, so the function calls ApplyGuardrail with
``source="OUTPUT"``, which applies the guardrail's output actions.

Long tool results are split into chunks of at most ``TOOL_CHUNK_CHARS`` characters.
The default (20,000 characters, 20 text units) is well under the ap-south-1 quota for
"Sensitive information policy maximum input size in text units" (1,000 text units) and
the "Sensitive information filter policy text units per second" quota (200). See
https://docs.aws.amazon.com/general/latest/gr/bedrock.html#limits_bedrock and check the
current values for your account.

A chunk boundary never falls inside an identifier. A cut is safe only where it doesn't
separate two identifier characters (letters, digits, ``._-@+``) or the groups of a
spaced number such as ``2345 6789 0123``. If a chunk has no safe cut, it's extended to
the end of the identifier run instead of being cut mid-value.
"""

from __future__ import annotations

import os
from typing import Any

import boto3
from botocore.config import Config

from pii_filter.normalize import normalize_digits
from pii_filter.settings import SOURCE_REGION

# Standard retry mode retries ThrottlingException with exponential backoff (3 retries).
runtime = boto3.client(
    "bedrock-runtime",
    region_name=SOURCE_REGION,
    config=Config(retries={"max_attempts": 4, "mode": "standard"}),
)
GUARDRAIL_ID = os.environ.get("GUARDRAIL_ID", "")
GUARDRAIL_VERSION = os.environ.get("GUARDRAIL_VERSION", "")
TOOL_CHUNK_CHARS = int(os.environ.get("TOOL_CHUNK_CHARS", "20000"))
# How far back from the chunk limit to look for a newline or sentence end.
PREFERRED_BOUNDARY_WINDOW = 2000
# Hard ceiling when a chunk must grow to keep an identifier whole (under 1,000 text units).
MAX_CHUNK_CHARS = 900_000
IDENTIFIER_PUNCTUATION = frozenset("._-@+")


def configure(guardrail_id: str, guardrail_version: str, chunk_chars: int) -> None:
    """Set the guardrail and chunk size from the request flow's settings."""
    global GUARDRAIL_ID, GUARDRAIL_VERSION, TOOL_CHUNK_CHARS
    GUARDRAIL_ID, GUARDRAIL_VERSION, TOOL_CHUNK_CHARS = guardrail_id, guardrail_version, chunk_chars


def _mask_single(text: str) -> str:
    """Return tool output with personal data masked by the guardrail (the post's function)."""
    result = runtime.apply_guardrail(
        guardrailIdentifier=GUARDRAIL_ID, guardrailVersion=GUARDRAIL_VERSION,
        source="OUTPUT", content=[{"text": {"text": normalize_digits(text)}}])
    # Don't log result["assessments"]: each match holds the original value
    # If you add a BLOCK policy, outputs holds the blocked message instead
    if result["action"] == "GUARDRAIL_INTERVENED" and result["outputs"]:
        return "".join(o["text"] for o in result["outputs"])
    return text


def _is_identifier_char(char: str) -> bool:
    return char.isalnum() or char in IDENTIFIER_PUNCTUATION


def _splits_identifier(text: str, cut: int) -> bool:
    """Return True if ending a chunk at ``cut`` (exclusive) would split an identifier."""
    if cut <= 0 or cut >= len(text):
        return False
    before, at = text[cut - 1], text[cut]
    if _is_identifier_char(before) and _is_identifier_char(at):
        return True
    # A single space between digit groups, as in a spaced Aadhaar, VID, or phone number.
    if at == " " and before.isdigit() and cut + 1 < len(text) and text[cut + 1].isdigit():
        return True
    if before == " " and at.isdigit() and cut >= 2 and text[cut - 2].isdigit():
        return True
    return False


def _find_cut(text: str, start: int, limit: int) -> int:
    """Return the index where the chunk that begins at ``start`` should end."""
    end = start + limit
    floor = max(start + 1, end - PREFERRED_BOUNDARY_WINDOW)
    for marker in ("\n", ". "):
        position = text.rfind(marker, floor, end)
        if position > start:
            cut = position + 1 if marker == ". " else position
            if not _splits_identifier(text, cut):
                return cut
    for cut in range(end, start, -1):
        if text[cut].isspace() and not _splits_identifier(text, cut):
            return cut
    for cut in range(end, start, -1):
        if not _splits_identifier(text, cut):
            return cut
    # No safe cut within the limit: grow the chunk to the end of the identifier run.
    ceiling = min(len(text), start + MAX_CHUNK_CHARS)
    for cut in range(end + 1, ceiling):
        if not _splits_identifier(text, cut):
            return cut
    return ceiling


def split_chunks(text: str, limit: int) -> list[tuple[str, str]]:
    """Split ``text`` into ``(chunk, separator)`` pairs; joining them rebuilds ``text``."""
    if limit < 2:
        raise ValueError("limit must be at least 2")
    pieces: list[tuple[str, str]] = []
    position = 0
    while len(text) - position > limit:
        cut = _find_cut(text, position, limit)
        sep_end = cut
        while sep_end < len(text) and text[sep_end].isspace():
            sep_end += 1
        pieces.append((text[position:cut], text[cut:sep_end]))
        position = sep_end
    pieces.append((text[position:], ""))
    return pieces


def _is_blocked(assessments: list[dict[str, Any]]) -> bool:
    for assessment in assessments:
        policy = assessment.get("sensitiveInformationPolicy") or {}
        for key in ("piiEntities", "regexes"):
            if any(item.get("action") == "BLOCKED" for item in policy.get(key, [])):
                return True
    return False


def _apply(text: str) -> tuple[str, list[dict[str, Any]], bool]:
    """Call ApplyGuardrail on one chunk; return masked text, assessments, and a blocked flag."""
    result = runtime.apply_guardrail(
        guardrailIdentifier=GUARDRAIL_ID,
        guardrailVersion=GUARDRAIL_VERSION,
        source="OUTPUT",
        content=[{"text": {"text": normalize_digits(text)}}],
    )
    assessments = result.get("assessments", [])
    if result["action"] == "GUARDRAIL_INTERVENED" and result["outputs"]:
        return "".join(o["text"] for o in result["outputs"]), assessments, _is_blocked(assessments)
    return text, assessments, False


def _mask_chunks(text: str) -> tuple[str, list[dict[str, Any]]]:
    """Mask each chunk. If any chunk is blocked, return only the blocked message."""
    masked: list[str] = []
    assessments: list[dict[str, Any]] = []
    for chunk, separator in split_chunks(text, TOOL_CHUNK_CHARS):
        if not chunk:
            masked.append(separator)
            continue
        chunk_text, chunk_assessments, blocked = _apply(chunk)
        assessments.extend(chunk_assessments)
        if blocked:
            return chunk_text, assessments
        masked.append(chunk_text + separator)
    return "".join(masked), assessments


def mask_tool_result_with_assessments(text: str) -> tuple[str, list[dict[str, Any]]]:
    """Return masked text and the assessments for the check-digit validator.

    The assessments hold original values. Keep them in memory only.
    """
    if not text:
        return text, []
    return _mask_chunks(text)


def mask_tool_result(text: str) -> str:
    """Return tool output with personal data masked by the guardrail."""
    if not text:
        return text
    if len(text) <= TOOL_CHUNK_CHARS:
        return _mask_single(text)
    return _mask_chunks(text)[0]


def mask_model_output(text: str) -> str:
    """Re-check a model response that contains Indian-script digits.

    The guardrail attached to Converse evaluates the raw model response. Regex filters
    use ASCII digit classes, so an identifier that the model writes in Devanagari,
    Bengali, or Tamil digits doesn't match them. When the response contains such
    digits, this function sends the normalized text through ApplyGuardrail with
    ``source="OUTPUT"``. Responses with ASCII digits only skip the extra call.
    """
    if not text or normalize_digits(text) == text:
        return text
    return mask_tool_result(text)
