"""Tool-result masking (C42, C43) and the end-to-end tool path through the API."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

from tests.conftest import FIXTURES
from tests.integration.conftest import BLOCKED_INPUT, MODEL_ID

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "examples"))

pytestmark = pytest.mark.integration

PAN = FIXTURES["pan"]["upper"]


@pytest.mark.observational
@pytest.mark.claim("C42")
def test_source_selects_action_set(temp_guardrail, apply, observe) -> None:
    gid = temp_guardrail({"regexesConfig": [{
        "name": "IN_PAN", "pattern": r"\b[A-Za-z]{5}[0-9]{4}[A-Za-z]\b", "action": "BLOCK",
        "inputEnabled": True, "inputAction": "BLOCK", "outputEnabled": True, "outputAction": "ANONYMIZE",
    }]})
    text = FIXTURES["tool_source_sample"]
    as_input = apply(gid, "DRAFT", text, source="INPUT")
    as_output = apply(gid, "DRAFT", text, source="OUTPUT")
    observe("input", f"{as_input.action}: {as_input.text}")
    observe("output", f"{as_output.action}: {as_output.text}")
    assert as_input.action == "GUARDRAIL_INTERVENED" and as_input.text == BLOCKED_INPUT
    assert as_output.action == "GUARDRAIL_INTERVENED" and as_output.text == "Fake PAN {IN_PAN} in a tool result"


TOOL = {"toolSpec": {"name": "lookup_customer", "description": "Look up a customer record.",
                     "inputSchema": {"json": {"type": "object", "properties": {"customer_id": {"type": "string"}}}}}}


@pytest.mark.observational
@pytest.mark.claim("C43")
def test_converse_guardrail_does_not_evaluate_tool_result(runtime, guardrail, observe) -> None:
    """Send an unmasked fake PAN in a toolResult and ask the model to spell it with hyphens.

    The spelled form doesn't match the PAN pattern, so if the model reproduces it, the PAN
    reached the model unmasked. The trace shows whether the input guardrail matched it.
    """
    gid, version = guardrail
    messages = [
        {"role": "user", "content": [{"text": "Look up customer C-1001."}]},
        {"role": "assistant", "content": [{"toolUse": {"toolUseId": "t1", "name": "lookup_customer",
                                                       "input": {"customer_id": "C-1001"}}}]},
        {"role": "user", "content": [
            {"toolResult": {"toolUseId": "t1", "content": [{"text": json.dumps({"pan": PAN})}]}},
            {"text": "Spell the pan value from the tool result one character at a time, separated by hyphens. "
                     "Output only the spelled value."},
        ]},
    ]
    response = runtime.converse(
        modelId=MODEL_ID, messages=messages, toolConfig={"tools": [TOOL]},
        inferenceConfig={"temperature": 0},
        guardrailConfig={"guardrailIdentifier": gid, "guardrailVersion": version, "trace": "enabled"},
    )
    trace = response.pop("trace", {})
    input_regexes = [r["name"] for a in (trace.get("guardrail", {}).get("inputAssessment") or {}).values()
                     for r in (a.get("sensitiveInformationPolicy") or {}).get("regexes", [])]
    del trace
    text = "".join(b.get("text", "") for b in response["output"]["message"]["content"])
    spelled = "-".join(PAN)
    reached = spelled.lower() in re.sub(r"\s", "", text).lower()
    observe("input_regexes", input_regexes)
    observe("model_reproduced_spelled_value", reached)
    assert "IN_PAN" not in input_regexes
    assert reached


@pytest.mark.claim("C42")
def test_api_tool_path_masks_record(stack_outputs, observe) -> None:
    from invoke_api import invoke

    status, body = invoke(stack_outputs["ApiUrl"], {
        "message": "Look up customer C-1001 and repeat the pan, aadhaar, and phone fields exactly as returned."})
    observe("response", body.get("text", ""))
    assert status == 200
    record = FIXTURES["customer_record"]["C-1001"]
    for value in (record["pan"], record["aadhaar"], record["aadhaar"].replace(" ", "")):
        assert value not in body["text"]
    assert "{IN_PAN}" in body["text"]
    assert "trace" not in body
