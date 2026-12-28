"""Request flow and handler tests with botocore Stubber (R8.1-R8.10, C37-C41, C53)."""

from __future__ import annotations

import copy
import json
import logging
from typing import Any

import boto3
import pytest
from botocore.stub import ANY, Stubber

from pii_filter import converse_flow, handler, tool_guard
from pii_filter.settings import Settings
from tests.conftest import FIXTURES

PAN = FIXTURES["pan"]["upper"]
AADHAAR = FIXTURES["aadhaar"]["spaced"]
MODEL_ID = "in.anthropic.claude-haiku-4-5-20251001-v1:0"
USAGE = {"inputTokens": 1, "outputTokens": 1, "totalTokens": 2}
METRICS = {"latencyMs": 1}


def make_settings(**overrides: Any) -> Settings:
    values = dict(
        model_id=MODEL_ID, guardrail_id="gr-test", guardrail_version="1", enable_comprehend=False,
        comprehend_min_score=0.8, latin_script_threshold=0.8, check_digit_validator=False,
        aadhaar_checksum="verhoeff", tool_chunk_chars=20000, trace="disabled",
        allow_debug_trace=False, enable_iam_test_hook=False, max_message_chars=8000,
    )
    values.update(overrides)
    return Settings(**values)


def converse_response(text: str = "", stop: str = "end_turn", tool: dict | None = None,
                      trace: dict | None = None) -> dict:
    content: list[dict] = [{"text": text}] if text else []
    if tool:
        content.append({"toolUse": tool})
    resp: dict[str, Any] = {
        "output": {"message": {"role": "assistant", "content": content}},
        "stopReason": stop, "usage": USAGE, "metrics": METRICS,
    }
    if trace:
        resp["trace"] = trace
    return resp


def regex_assessment(name: str, match: str) -> dict:
    return {"sensitiveInformationPolicy": {"piiEntities": [], "regexes": [
        {"name": name, "match": match, "regex": "x", "action": "ANONYMIZED"}]}}


@pytest.fixture
def bedrock():
    client = boto3.client("bedrock-runtime", region_name="ap-south-1")
    calls: list[dict] = []

    def capture(params: dict, **_: Any) -> None:
        calls.append(copy.deepcopy(params))

    client.meta.events.register("provide-client-params.bedrock-runtime.Converse", capture)
    with Stubber(client) as stub:
        yield client, stub, calls
        stub.assert_no_pending_responses()


@pytest.fixture
def tool_stub(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(tool_guard, "GUARDRAIL_ID", "gr-test")
    monkeypatch.setattr(tool_guard, "GUARDRAIL_VERSION", "1")
    with Stubber(tool_guard.runtime) as stub:
        yield stub


@pytest.mark.claim("C53")
def test_client_uses_bedrock_runtime_endpoint() -> None:
    url = converse_flow.runtime.meta.endpoint_url
    assert url == "https://bedrock-runtime.ap-south-1.amazonaws.com"
    assert "mantle" not in url


@pytest.mark.claim("C37")
def test_order_normalize_comprehend_converse(bedrock, monkeypatch: pytest.MonkeyPatch) -> None:
    client, stub, calls = bedrock
    seen: list[str] = []

    def fake_redact(_client, text, *_args):
        seen.append(text)
        return text.replace(AADHAAR, "[IN_AADHAAR]"), ["IN_AADHAAR"]

    monkeypatch.setattr(converse_flow, "redact_with_comprehend", fake_redact)
    stub.add_response("converse", converse_response("OK"))
    result = converse_flow.run_conversation(
        f"Aadhaar {FIXTURES['indian_digits']['devanagari_aadhaar']}",
        settings=make_settings(enable_comprehend=True), runtime_client=client, comprehend_client=object(),
    )
    assert seen == [f"Aadhaar {AADHAAR}"]  # normalized before Comprehend
    call = calls[0]
    assert call["modelId"] == MODEL_ID
    assert call["guardrailConfig"] == {"guardrailIdentifier": "gr-test", "guardrailVersion": "1", "trace": "disabled"}
    assert call["messages"][0]["content"][0]["text"] == "Aadhaar [IN_AADHAAR]"
    assert result["comprehendTypes"] == ["IN_AADHAAR"]


@pytest.mark.claim("C38")
def test_masking_unknown_without_trace(bedrock) -> None:
    client, stub, _ = bedrock
    stub.add_response("converse", converse_response("Hi", stop="guardrail_intervened"))
    result = converse_flow.run_conversation("hello", settings=make_settings(), runtime_client=client)
    assert result["masking"] == "unknown"


@pytest.mark.claim("C38")
def test_masking_from_trace_not_stop_reason(bedrock) -> None:
    client, stub, calls = bedrock
    trace = {"guardrail": {"inputAssessment": {"gr-test": regex_assessment("IN_PAN", PAN)}}}
    stub.add_response("converse", converse_response("Noted {IN_PAN}", stop="end_turn", trace=trace))
    result = converse_flow.run_conversation(f"PAN {PAN}", enable_trace=True, settings=make_settings(), runtime_client=client)
    assert calls[0]["guardrailConfig"]["trace"] == "enabled"
    assert result["stopReason"] == "end_turn"
    assert result["masking"] == "anonymized"


@pytest.mark.claim("C39")
def test_response_has_no_trace(bedrock) -> None:
    client, stub, _ = bedrock
    trace = {"guardrail": {"modelOutput": [f"PAN {PAN}"], "outputAssessments": {"gr-test": [regex_assessment("IN_PAN", PAN)]}}}
    stub.add_response("converse", converse_response("PAN {IN_PAN}", stop="guardrail_intervened", trace=trace))
    result = converse_flow.run_conversation("x", enable_trace=True, settings=make_settings(), runtime_client=client)
    assert "trace" not in result
    assert PAN not in json.dumps(result)


@pytest.mark.claim("C40")
def test_user_system_text_wrapped_in_guard_content(bedrock) -> None:
    client, stub, calls = bedrock
    stub.add_response("converse", converse_response("OK"))
    converse_flow.run_conversation("hi", system_text=f"Customer PAN {PAN}", settings=make_settings(), runtime_client=client)
    system = calls[0]["system"]
    assert system[0] == {"text": converse_flow.STATIC_SYSTEM_PROMPT}
    assert system[1] == {"guardContent": {"text": {"text": f"Customer PAN {PAN}"}}}


def test_default_system_has_no_user_data(bedrock) -> None:
    client, stub, calls = bedrock
    stub.add_response("converse", converse_response("OK"))
    converse_flow.run_conversation("hi", settings=make_settings(), runtime_client=client)
    assert calls[0]["system"] == [{"text": converse_flow.STATIC_SYSTEM_PROMPT}]


def test_tool_result_masked_before_model(bedrock, tool_stub) -> None:
    client, stub, calls = bedrock
    tool = {"toolUseId": "t1", "name": "lookup_customer", "input": {"customer_id": "C-1001"}}
    stub.add_response("converse", converse_response(stop="tool_use", tool=tool))
    stub.add_response("converse", converse_response("PAN {IN_PAN}"))
    tool_stub.add_response(
        "apply_guardrail",
        {"usage": {"topicPolicyUnits": 0, "contentPolicyUnits": 0, "wordPolicyUnits": 0,
                   "sensitiveInformationPolicyUnits": 1, "sensitiveInformationPolicyFreeUnits": 0,
                   "contextualGroundingPolicyUnits": 0},
         "action": "GUARDRAIL_INTERVENED", "outputs": [{"text": '{"pan": "{IN_PAN}"}'}], "assessments": []},
        {"guardrailIdentifier": "gr-test", "guardrailVersion": "1", "source": "OUTPUT", "content": ANY},
    )
    result = converse_flow.run_conversation("Look up C-1001", settings=make_settings(), runtime_client=client)
    second = calls[1]["messages"]
    tool_result = second[-1]["content"][0]["toolResult"]
    assert tool_result["toolUseId"] == "t1"
    assert tool_result["content"] == [{"text": '{"pan": "{IN_PAN}"}'}]
    assert PAN not in json.dumps(second)
    assert result["text"] == "PAN {IN_PAN}"


@pytest.mark.claim("C33")
def test_final_response_with_indian_digits_is_rechecked(bedrock, tool_stub) -> None:
    client, stub, _ = bedrock
    devanagari = FIXTURES["indian_digits"]["devanagari_aadhaar"]
    stub.add_response("converse", converse_response(f"आपका आधार {devanagari} है"))
    tool_stub.add_response(
        "apply_guardrail",
        {"usage": {"topicPolicyUnits": 0, "contentPolicyUnits": 0, "wordPolicyUnits": 0,
                   "sensitiveInformationPolicyUnits": 1, "sensitiveInformationPolicyFreeUnits": 0,
                   "contextualGroundingPolicyUnits": 0},
         "action": "GUARDRAIL_INTERVENED", "outputs": [{"text": "आपका आधार {IN_AADHAAR} है"}], "assessments": []},
        {"guardrailIdentifier": "gr-test", "guardrailVersion": "1", "source": "OUTPUT",
         "content": [{"text": {"text": f"आपका आधार {AADHAAR} है"}}]},
    )
    result = converse_flow.run_conversation("x", settings=make_settings(), runtime_client=client)
    tool_stub.assert_no_pending_responses()
    assert result["text"] == "आपका आधार {IN_AADHAAR} है"


def test_final_response_with_ascii_digits_skips_recheck(bedrock, tool_stub) -> None:
    client, stub, _ = bedrock
    stub.add_response("converse", converse_response("Order 12345 ships today."))
    result = converse_flow.run_conversation("x", settings=make_settings(), runtime_client=client)
    assert result["text"] == "Order 12345 ships today."


def test_tool_loop_stops_after_five(bedrock, monkeypatch: pytest.MonkeyPatch) -> None:
    client, stub, _ = bedrock
    monkeypatch.setattr(tool_guard, "mask_tool_result", lambda text: "{masked}")
    tool = {"toolUseId": "t", "name": "lookup_customer", "input": {"customer_id": "C-1001"}}
    for _ in range(6):
        stub.add_response("converse", converse_response(stop="tool_use", tool=tool))
    result = converse_flow.run_conversation("loop", settings=make_settings(), runtime_client=client)
    assert result["stopReason"] == "tool_use"


@pytest.mark.claim("C13b")
def test_check_digit_validator_relabels_output(bedrock) -> None:
    client, stub, calls = bedrock
    account = FIXTURES["refund_sample"]["account"]
    trace = {"guardrail": {"outputAssessments": {"gr-test": [regex_assessment("IN_AADHAAR", account)]}}}
    stub.add_response("converse", converse_response("Account {IN_AADHAAR}", stop="guardrail_intervened", trace=trace))
    result = converse_flow.run_conversation(
        "x", settings=make_settings(check_digit_validator=True), runtime_client=client
    )
    assert calls[0]["guardrailConfig"]["trace"] == "enabled"
    assert result["text"] == "Account {NUMBER}"
    assert account not in json.dumps(result)


@pytest.mark.claim("C58")
def test_full_flow_logs_no_fixture_values(bedrock, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    client, stub, _ = bedrock
    trace = {"guardrail": {"inputAssessment": {"gr-test": regex_assessment("IN_PAN", PAN)}}}
    stub.add_response("converse", converse_response("PAN {IN_PAN}", trace=trace))
    converse_flow.run_conversation(f"My PAN {PAN} and Aadhaar {AADHAAR}", enable_trace=True,
                                   settings=make_settings(), runtime_client=client)
    assert PAN not in caplog.text
    assert AADHAAR not in caplog.text
    assert "IN_PAN" in caplog.text  # entity type names are allowed


# Handler tests


def _event(body: Any) -> dict:
    return {"body": body if isinstance(body, str) or body is None else json.dumps(body),
            "requestContext": {"requestId": "req-1"}}


def test_handler_rejects_missing_message() -> None:
    resp = handler.handler(_event({}), None)
    assert resp["statusCode"] == 400


def test_handler_rejects_bad_json() -> None:
    resp = handler.handler(_event("{not json"), None)
    assert resp["statusCode"] == 400
    assert "not json" not in resp["body"]


def test_handler_rejects_long_message(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MAX_MESSAGE_CHARS", "10")
    resp = handler.handler(_event({"message": "x" * 11}), None)
    assert resp["statusCode"] == 400


def test_handler_500_does_not_echo_input(monkeypatch: pytest.MonkeyPatch) -> None:
    from botocore.exceptions import ClientError

    def boom(*_a, **_k):
        raise ClientError({"Error": {"Code": "ValidationException", "Message": PAN}}, "Converse")

    monkeypatch.setattr(converse_flow, "run_conversation", boom)
    resp = handler.handler(_event({"message": f"PAN {PAN}"}), None)
    assert resp["statusCode"] == 500
    assert PAN not in resp["body"]
    assert json.loads(resp["body"])["requestId"] == "req-1"


def _capture_run(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    seen: list[dict] = []

    def fake_run(message, system, enable_trace=False, request_id="", settings=None):
        seen.append({"enable_trace": enable_trace})
        return {"text": "ok", "stopReason": "end_turn", "masking": "unknown",
                "comprehendTypes": [], "requestId": request_id, "trace": {"x": 1}}

    monkeypatch.setattr(converse_flow, "run_conversation", fake_run)
    return seen


@pytest.mark.claim("C39")
def test_debug_trace_ignored_unless_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _capture_run(monkeypatch)
    monkeypatch.delenv("ALLOW_DEBUG_TRACE", raising=False)
    resp = handler.handler(_event({"message": "hi", "debugTrace": True}), None)
    assert resp["statusCode"] == 200
    assert seen[-1]["enable_trace"] is False
    assert "trace" not in json.loads(resp["body"])
    monkeypatch.setenv("ALLOW_DEBUG_TRACE", "true")
    handler.handler(_event({"message": "hi", "debugTrace": True}), None)
    assert seen[-1]["enable_trace"] is True


def test_iam_test_hook_disabled_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    _capture_run(monkeypatch)
    monkeypatch.delenv("ENABLE_IAM_TEST_HOOK", raising=False)
    resp = handler.handler(_event({"message": "hi", "iamTestHook": "no-guardrail"}), None)
    assert "errorCode" not in json.loads(resp["body"])
