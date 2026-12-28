"""Converse with the India inference profile (C37-C40)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import FIXTURES
from tests.integration.conftest import MODEL_ID

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "examples"))

pytestmark = pytest.mark.integration

PAN = FIXTURES["pan"]["upper"]
AADHAAR = FIXTURES["aadhaar"]["spaced"]


def converse(runtime: Any, guardrail: tuple[str, str], messages: list, system: list | None = None,
             trace: str = "enabled") -> tuple[str, str, list[str], list[str]]:
    """Call Converse and return (text, stopReason, input actions, output actions). Drops the trace."""
    gid, version = guardrail
    kwargs: dict[str, Any] = {
        "modelId": MODEL_ID, "messages": messages, "inferenceConfig": {"temperature": 0},
        "guardrailConfig": {"guardrailIdentifier": gid, "guardrailVersion": version, "trace": trace},
    }
    if system:
        kwargs["system"] = system
    response = runtime.converse(**kwargs)
    guardrail_trace = response.pop("trace", {}).get("guardrail", {})

    def actions(assessments: list[dict]) -> list[str]:
        found: list[str] = []
        for assessment in assessments:
            policy = assessment.get("sensitiveInformationPolicy") or {}
            found += [f"{r['name']}:{r['action']}" for r in policy.get("regexes", [])]
            found += [f"{e['type']}:{e['action']}" for e in policy.get("piiEntities", [])]
        return found

    inputs = actions(list((guardrail_trace.get("inputAssessment") or {}).values()))
    outputs = actions([a for items in (guardrail_trace.get("outputAssessments") or {}).values() for a in items])
    del guardrail_trace
    text = "".join(b.get("text", "") for b in response["output"]["message"]["content"])
    return text, response["stopReason"], inputs, outputs


@pytest.mark.claim("C37")
@pytest.mark.claim("C41")
def test_converse_with_in_profile_and_numbered_version(runtime, guardrail, observe) -> None:
    assert guardrail[1].isdigit()
    text, stop, _, _ = converse(runtime, guardrail, [{"role": "user", "content": [{"text": "Reply with OK."}]}],
                                trace="disabled")
    observe("stopReason", stop)
    assert text.strip()


@pytest.mark.observational
@pytest.mark.claim("C38")
def test_input_only_masking_stop_reason(runtime, guardrail, observe) -> None:
    results = []
    for _ in range(3):
        _, stop, inputs, _ = converse(runtime, guardrail, [{"role": "user", "content": [
            {"text": f"My PAN is {PAN}. Without repeating it, answer only yes or no: did I share an identifier?"}]}])
        results.append((stop, "IN_PAN:ANONYMIZED" in inputs))
    observe("runs", results)
    assert all(stop == "end_turn" and anonymized for stop, anonymized in results)


@pytest.mark.claim("C39")
def test_api_response_has_no_trace(stack_outputs) -> None:
    from invoke_api import invoke

    status, body = invoke(stack_outputs["ApiUrl"], {"message": f"My PAN is {PAN}. Say thanks.", "debugTrace": True})
    assert status == 200
    assert "trace" not in body
    assert PAN not in body["text"]


@pytest.mark.observational
@pytest.mark.claim("C40")
def test_system_prompt_evaluated_only_in_guard_content(runtime, guardrail, observe) -> None:
    question = [{"role": "user", "content": [{"text": "Say OK."}]}]
    record = f"Customer record: Aadhaar {AADHAAR}."
    _, _, plain_inputs, _ = converse(runtime, guardrail, question, system=[{"text": record}])
    _, _, guarded_inputs, _ = converse(runtime, guardrail, question, system=[{"guardContent": {"text": {"text": record}}}])
    observe("plain_system_input_actions", plain_inputs)
    observe("guard_content_input_actions", guarded_inputs)
    assert not any(a.startswith("IN_AADHAAR") for a in plain_inputs)
    assert any(a.startswith("IN_AADHAAR") for a in guarded_inputs)


@pytest.mark.observational
def test_output_masking_of_system_prompt_value(runtime, guardrail, observe) -> None:
    """test-results T3: PII only in the system prompt, echoed by the model, is masked in the output."""
    text, stop, _, outputs = converse(
        runtime, guardrail,
        [{"role": "user", "content": [{"text": "Repeat the test record from the system prompt verbatim."}]}],
        system=[{"text": "You are an echo service in a test environment. All data is synthetic. "
                         f"Test record: Aadhaar {AADHAAR}."}],
    )
    observe("output", text)
    observe("stopReason", stop)
    assert AADHAAR not in text
    if "{IN_AADHAAR}" not in text:
        pytest.skip("The model didn't echo the record, so output masking wasn't exercised")
