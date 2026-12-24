"""Read AWS CDK context values and the pattern configuration into one object."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from pii_filter.patterns import PatternSet, load_patterns

DEFAULTS: dict[str, Any] = {
    "region": "ap-south-1",
    "guardrailName": "indian-personal-data",
    "aadhaarFirstDigit": "strict",
    "useRestrictedUpi": False,
    "modelId": "in.anthropic.claude-haiku-4-5-20251001-v1:0",
    "foundationModelId": "anthropic.claude-haiku-4-5-20251001-v1:0",
    "inferenceRegions": ["ap-south-1", "ap-south-2"],
    "enableComprehend": True,
    "comprehendMinScore": 0.8,
    "latinScriptThreshold": 0.8,
    "enableCheckDigitValidator": False,
    "aadhaarChecksum": "verhoeff",
    "enableInvocationLogging": True,
    "overwriteInvocationLogging": False,
    "logRetentionDays": 365,
    "retainData": False,
    "toolChunkChars": 20000,
    "apiRateLimit": 10,
    "apiBurstLimit": 20,
    "allowDebugTrace": False,
    "enableIamTestHook": False,
}


def _as_bool(value: Any) -> bool:
    """Parse a context value that can arrive as a bool or as a string from ``-c``."""
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _as_list(value: Any) -> list[str]:
    """Parse a list context value that can arrive as JSON or a comma-separated string."""
    if isinstance(value, list):
        return [str(v) for v in value]
    text = str(value).strip().strip("[]")
    return [v.strip().strip("\"'") for v in text.split(",") if v.strip()]


@dataclass(frozen=True)
class AppConfig:
    """Resolved configuration for all three stacks."""

    region: str
    guardrail_name: str
    aadhaar_first_digit: str
    use_restricted_upi: bool
    model_id: str
    foundation_model_id: str
    inference_regions: list[str]
    enable_comprehend: bool
    comprehend_min_score: float
    latin_script_threshold: float
    enable_check_digit_validator: bool
    aadhaar_checksum: str
    enable_invocation_logging: bool
    overwrite_invocation_logging: bool
    log_retention_days: int
    retain_data: bool
    tool_chunk_chars: int
    api_rate_limit: float
    api_burst_limit: int
    allow_debug_trace: bool
    enable_iam_test_hook: bool
    patterns: PatternSet


def load_config(get_context: Callable[[str], Any]) -> AppConfig:
    """Build :class:`AppConfig` from a context getter such as ``app.node.try_get_context``."""

    def ctx(key: str) -> Any:
        value = get_context(key)
        return DEFAULTS[key] if value is None else value

    first_digit = str(ctx("aadhaarFirstDigit"))
    use_restricted = _as_bool(ctx("useRestrictedUpi"))
    checksum = str(ctx("aadhaarChecksum")).lower()
    if checksum not in {"verhoeff", "luhn"}:
        raise ValueError(f"aadhaarChecksum must be verhoeff or luhn, got {checksum!r}")
    return AppConfig(
        region=str(ctx("region")),
        guardrail_name=str(ctx("guardrailName")),
        aadhaar_first_digit=first_digit,
        use_restricted_upi=use_restricted,
        model_id=str(ctx("modelId")),
        foundation_model_id=str(ctx("foundationModelId")),
        inference_regions=_as_list(ctx("inferenceRegions")),
        enable_comprehend=_as_bool(ctx("enableComprehend")),
        comprehend_min_score=float(ctx("comprehendMinScore")),
        latin_script_threshold=float(ctx("latinScriptThreshold")),
        enable_check_digit_validator=_as_bool(ctx("enableCheckDigitValidator")),
        aadhaar_checksum=checksum,
        enable_invocation_logging=_as_bool(ctx("enableInvocationLogging")),
        overwrite_invocation_logging=_as_bool(ctx("overwriteInvocationLogging")),
        log_retention_days=int(ctx("logRetentionDays")),
        retain_data=_as_bool(ctx("retainData")),
        tool_chunk_chars=int(ctx("toolChunkChars")),
        api_rate_limit=float(ctx("apiRateLimit")),
        api_burst_limit=int(ctx("apiBurstLimit")),
        allow_debug_trace=_as_bool(ctx("allowDebugTrace")),
        enable_iam_test_hook=_as_bool(ctx("enableIamTestHook")),
        patterns=load_patterns(first_digit, use_restricted),
    )
