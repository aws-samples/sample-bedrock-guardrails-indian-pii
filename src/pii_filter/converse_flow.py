"""Request flow that applies each layer in the order the blog post describes.

1. Normalize Indian-script digits to ASCII.
2. For Latin-script text, redact what Amazon Comprehend finds (optional).
3. Call Converse on bedrock-runtime with the guardrail masking the input.
4. If the model requests a tool, run it and mask the result with ApplyGuardrail
   (``source="OUTPUT"``) before returning it as ``toolResult``.
5. Get the final response, with the guardrail masking the output. If the response
   contains Indian-script digits, normalize it and re-check it with ApplyGuardrail.
6. Drop the guardrail trace.
7. Return the response.
"""

from __future__ import annotations

import time
from typing import Any

import boto3
from botocore.config import Config

from pii_filter import tool_guard
from pii_filter.checkdigit import regex_matches_from_assessments, relabel_placeholders
from pii_filter.comprehend_layer import make_client as make_comprehend_client
from pii_filter.comprehend_layer import redact_with_comprehend
from pii_filter.normalize import normalize_digits
from pii_filter.safe_logging import log_event
from pii_filter.settings import SOURCE_REGION, Settings, load_settings
from pii_filter.tools import TOOL_SPEC, run_tool

MAX_TOOL_ITERATIONS = 5
IAM_TEST_HOOK_MODES = frozenset({"no-guardrail", "draft-version", "other-guardrail"})
# A well-formed guardrail ID that isn't the required one, for the IAM test hook.
OTHER_GUARDRAIL_ID = "abcdefghijkl"
STATIC_SYSTEM_PROMPT = (
    "You are a customer support assistant for a fictional Indian bank. "
    "Placeholders in curly braces, such as {IN_PAN}, replace personal data. "
    "Repeat placeholders as they are and don't ask for the original values."
)

# bedrock-runtime, not bedrock-mantle: the mantle endpoint doesn't support Guardrails.
# No endpoint override, so the client uses the Regional bedrock-runtime endpoint.
runtime = boto3.client(
    "bedrock-runtime",
    region_name=SOURCE_REGION,
    config=Config(retries={"max_attempts": 4, "mode": "standard"}),
)
comprehend = make_comprehend_client()


def build_system(system_text: str | None) -> list[dict[str, Any]]:
    """Return the system blocks; user-supplied system text goes in ``guardContent``.

    The guardrail evaluates system prompt text only inside ``guardContent``.
    """
    blocks: list[dict[str, Any]] = [{"text": STATIC_SYSTEM_PROMPT}]
    if system_text:
        blocks.append({"guardContent": {"text": {"text": normalize_digits(system_text)}}})
    return blocks


def _collect_assessments(trace: dict[str, Any] | None) -> tuple[list[dict], list[dict]]:
    """Return ``(input_assessments, output_assessments)`` from a Converse trace."""
    guardrail = (trace or {}).get("guardrail") or {}
    inputs = list((guardrail.get("inputAssessment") or {}).values())
    outputs: list[dict] = []
    for items in (guardrail.get("outputAssessments") or {}).values():
        outputs.extend(items)
    return inputs, outputs


def _actions(assessments: list[dict]) -> set[str]:
    """Return the set of sensitive information policy actions in ``assessments``."""
    actions: set[str] = set()
    for assessment in assessments:
        policy = assessment.get("sensitiveInformationPolicy") or {}
        for key in ("piiEntities", "regexes"):
            for item in policy.get(key, []):
                if item.get("action"):
                    actions.add(item["action"])
    return actions


def _entity_types(assessments: list[dict]) -> list[str]:
    """Return entity type and regex names (never values) found in ``assessments``."""
    names: set[str] = set()
    for assessment in assessments:
        policy = assessment.get("sensitiveInformationPolicy") or {}
        names.update(item["type"] for item in policy.get("piiEntities", []) if "type" in item)
        names.update(item["name"] for item in policy.get("regexes", []) if "name" in item)
    return sorted(names)


def masking_status(trace: dict[str, Any] | None, trace_enabled: bool) -> str:
    """Return the masking status from the guardrail trace, never from ``stopReason``."""
    if not trace_enabled:
        return "unknown"
    inputs, outputs = _actions_pair(trace)
    actions = inputs | outputs
    if "BLOCKED" in actions:
        return "blocked"
    if "ANONYMIZED" in actions:
        return "anonymized"
    return "none"


def _actions_pair(trace: dict[str, Any] | None) -> tuple[set[str], set[str]]:
    inputs, outputs = _collect_assessments(trace)
    return _actions(inputs), _actions(outputs)


def _text_of(message: dict[str, Any]) -> str:
    return "".join(block["text"] for block in message.get("content", []) if "text" in block)


def run_conversation(
    user_text: str,
    system_text: str | None = None,
    enable_trace: bool = False,
    request_id: str = "",
    settings: Settings | None = None,
    runtime_client: Any = None,
    comprehend_client: Any = None,
) -> dict[str, Any]:
    """Run one conversation turn and return a response without the trace."""
    cfg = settings or load_settings()
    bedrock = runtime_client or runtime
    started = time.monotonic()
    tool_guard.configure(cfg.guardrail_id, cfg.guardrail_version, cfg.tool_chunk_chars)

    text = normalize_digits(user_text)
    comprehend_types: list[str] = []
    if cfg.enable_comprehend:
        text, comprehend_types = redact_with_comprehend(
            comprehend_client or comprehend, text, cfg.comprehend_min_score, cfg.latin_script_threshold
        )

    # The check-digit validator needs the original matches, which only the trace holds.
    trace_on = enable_trace or cfg.check_digit_validator or cfg.trace == "enabled"
    guardrail_config = {
        "guardrailIdentifier": cfg.guardrail_id,
        "guardrailVersion": cfg.guardrail_version,
        "trace": "enabled" if trace_on else "disabled",
    }
    messages: list[dict[str, Any]] = [{"role": "user", "content": [{"text": text}]}]
    system = build_system(system_text)
    traces: list[dict[str, Any]] = []
    tool_assessments: list[dict[str, Any]] = []

    response: dict[str, Any] = {}
    iterations = 0
    while True:
        response = bedrock.converse(
            modelId=cfg.model_id,
            messages=messages,
            system=system,
            toolConfig={"tools": [TOOL_SPEC]},
            guardrailConfig=guardrail_config,
        )
        if "trace" in response:
            traces.append(response.pop("trace"))
        if response.get("stopReason") != "tool_use" or iterations >= MAX_TOOL_ITERATIONS:
            break
        iterations += 1
        assistant = response["output"]["message"]
        messages.append(assistant)
        results: list[dict[str, Any]] = []
        for block in assistant.get("content", []):
            if "toolUse" not in block:
                continue
            tool_use = block["toolUse"]
            raw = run_tool(tool_use["name"], tool_use.get("input") or {})
            if cfg.check_digit_validator:
                masked, assessments = tool_guard.mask_tool_result_with_assessments(raw)
                masked = relabel_placeholders(
                    masked, regex_matches_from_assessments(assessments), cfg.aadhaar_checksum
                )
                tool_assessments.extend(_strip_values(assessments))
                del assessments
            else:
                masked = tool_guard.mask_tool_result(raw)
            results.append(
                {"toolResult": {"toolUseId": tool_use["toolUseId"], "content": [{"text": masked}]}}
            )
        messages.append({"role": "user", "content": results})

    final_text = _text_of(response.get("output", {}).get("message", {}))
    last_trace = traces[-1] if traces else None
    if cfg.check_digit_validator and last_trace is not None:
        _, outputs = _collect_assessments(last_trace)
        final_text = relabel_placeholders(
            final_text, regex_matches_from_assessments(outputs), cfg.aadhaar_checksum
        )
    # The Converse guardrail checked the raw response; re-check Indian-script digits.
    final_text = tool_guard.mask_model_output(final_text)

    masking = "unknown"
    entity_types: list[str] = []
    if trace_on:
        merged: dict[str, Any] = {"guardrail": {"inputAssessment": {}, "outputAssessments": {}}}
        for trace in traces:
            guardrail = trace.get("guardrail") or {}
            merged["guardrail"]["inputAssessment"].update(guardrail.get("inputAssessment") or {})
            for key, items in (guardrail.get("outputAssessments") or {}).items():
                merged["guardrail"]["outputAssessments"].setdefault(key, []).extend(items)
        masking = masking_status(merged, True)
        inputs, outputs = _collect_assessments(merged)
        entity_types = _entity_types(inputs + outputs + tool_assessments)
    # Drop the unmasked trace before returning.
    traces.clear()

    stop_reason = response.get("stopReason", "")
    log_event(
        "conversation",
        requestId=request_id,
        durationMs=int((time.monotonic() - started) * 1000),
        stopReason=stop_reason,
        masking=masking,
        entityTypes=entity_types + comprehend_types,
        iterations=iterations,
    )
    return {
        "text": final_text,
        "stopReason": stop_reason,
        "masking": masking,
        "comprehendTypes": comprehend_types,
        "requestId": request_id,
    }


def _strip_values(assessments: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return a copy of assessments with only names and types, no matched values."""
    stripped: list[dict[str, Any]] = []
    for assessment in assessments:
        policy = assessment.get("sensitiveInformationPolicy") or {}
        stripped.append(
            {
                "sensitiveInformationPolicy": {
                    "piiEntities": [{"type": i.get("type")} for i in policy.get("piiEntities", [])],
                    "regexes": [{"name": i.get("name")} for i in policy.get("regexes", [])],
                }
            }
        )
    return stripped


def call_without_guardrail(mode: str, settings: Settings | None = None) -> str:
    """Test-only hook: call Converse without the required guardrail and return the error code.

    Modes (the AWS Lambda execution role must deny all three):
    - ``no-guardrail``: no ``guardrailConfig``.
    - ``draft-version``: the required guardrail, but its DRAFT version.
    - ``other-guardrail``: a different guardrail ID (``OTHER_GUARDRAIL_ID``), version 1.

    Used only when ``ENABLE_IAM_TEST_HOOK=true``.
    """
    from botocore.exceptions import ClientError

    cfg = settings or load_settings()
    kwargs: dict[str, Any] = {
        "modelId": cfg.model_id,
        "messages": [{"role": "user", "content": [{"text": "Reply with OK."}]}],
    }
    if mode == "draft-version":
        kwargs["guardrailConfig"] = {"guardrailIdentifier": cfg.guardrail_id, "guardrailVersion": "DRAFT"}
    elif mode == "other-guardrail":
        kwargs["guardrailConfig"] = {"guardrailIdentifier": OTHER_GUARDRAIL_ID, "guardrailVersion": "1"}
    try:
        runtime.converse(**kwargs)
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code", "ClientError")
    return "Allowed"
