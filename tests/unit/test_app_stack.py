"""AppStack assertion tests (R8.1, R11.5, R12.1-R12.4; C56, C57)."""

from __future__ import annotations

import json

import pytest

from tests.unit.stack_helpers import TEST_ACCOUNT, only, resources, synth

PROFILE_ARN = f"arn:aws:bedrock:ap-south-1:{TEST_ACCOUNT}:inference-profile/in.anthropic.claude-haiku-4-5-20251001-v1:0"
MODEL_ARNS = [
    "arn:aws:bedrock:ap-south-1::foundation-model/anthropic.claude-haiku-4-5-20251001-v1:0",
    "arn:aws:bedrock:ap-south-2::foundation-model/anthropic.claude-haiku-4-5-20251001-v1:0",
]


@pytest.fixture(scope="module")
def template():
    return synth()["AppStack"]


def _function(template) -> dict:
    for fn in resources(template, "AWS::Lambda::Function").values():
        if fn["Properties"].get("FunctionName") == "indian-pii-filter":
            return fn
    raise AssertionError("function not found")


def _statements(template) -> dict[str, dict]:
    statements: dict[str, dict] = {}
    for policy in resources(template, "AWS::IAM::Policy").values():
        for statement in policy["Properties"]["PolicyDocument"]["Statement"]:
            if "Sid" in statement:
                statements[statement["Sid"]] = statement
    return statements


def test_runtime_and_environment(template) -> None:
    props = _function(template)["Properties"]
    assert props["Runtime"] == "python3.13"
    assert props["Architectures"] == ["arm64"]
    env = props["Environment"]["Variables"]
    assert env["MODEL_ID"] == "in.anthropic.claude-haiku-4-5-20251001-v1:0"
    assert env["TRACE"] == "disabled"
    assert env["CHECK_DIGIT_VALIDATOR"] == "off"
    assert env["ALLOW_DEBUG_TRACE"] == "false"
    assert env["ENABLE_IAM_TEST_HOOK"] == "false"
    assert {"GUARDRAIL_ID", "GUARDRAIL_VERSION", "TOOL_CHUNK_CHARS", "AADHAAR_CHECKSUM"} <= set(env)


@pytest.mark.claim("C56")
def test_invoke_model_resources(template) -> None:
    statement = _statements(template)["InvokeModelWithRequiredGuardrail"]
    assert statement["Action"] == "bedrock:InvokeModel"
    assert sorted(statement["Resource"]) == sorted([PROFILE_ARN, *MODEL_ARNS])


@pytest.mark.claim("C57")
def test_guardrail_identifier_condition_uses_version_arn(template) -> None:
    statements = _statements(template)
    allow = statements["InvokeModelWithRequiredGuardrail"]["Condition"]["StringEquals"]["bedrock:GuardrailIdentifier"]
    deny = statements["DenyInvokeModelWithoutRequiredGuardrail"]
    assert deny["Effect"] == "Deny"
    assert deny["Condition"]["StringNotEquals"]["bedrock:GuardrailIdentifier"] == allow
    rendered = json.dumps(allow)
    assert "GuardrailArn" in rendered and "GuardrailVersion" in rendered and '":"' in rendered.replace(" ", "")


def test_apply_guardrail_and_comprehend(template) -> None:
    statements = _statements(template)
    apply = statements["ApplyGuardrail"]
    assert apply["Action"] == "bedrock:ApplyGuardrail"
    assert "GuardrailArn" in json.dumps(apply["Resource"])
    comprehend = statements["ComprehendPii"]
    assert sorted(comprehend["Action"]) == ["comprehend:ContainsPiiEntities", "comprehend:DetectPiiEntities"]
    assert comprehend["Resource"] == "*"
    assert statements["DecryptGuardrail"]["Action"] == "kms:Decrypt"


def test_no_extra_actions(template) -> None:
    actions: set[str] = set()
    for statement in _statements(template).values():
        value = statement["Action"]
        actions.update([value] if isinstance(value, str) else value)
    assert actions == {
        "bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream", "bedrock:ApplyGuardrail",
        "kms:Decrypt", "comprehend:ContainsPiiEntities", "comprehend:DetectPiiEntities",
        "logs:CreateLogStream", "logs:PutLogEvents",
    }


def test_function_log_group(template) -> None:
    groups = [g for g in resources(template, "AWS::Logs::LogGroup").values()
              if g["Properties"].get("LogGroupName") == "/aws/lambda/indian-pii-filter"]
    assert groups and groups[0]["Properties"]["RetentionInDays"] == 30
    assert "KmsKeyId" in groups[0]["Properties"]


def test_every_method_uses_iam(template) -> None:
    methods = resources(template, "AWS::ApiGateway::Method")
    assert methods
    for method in methods.values():
        assert method["Properties"]["AuthorizationType"] == "AWS_IAM"


def test_no_unauthenticated_route_under_any_context() -> None:
    for context in ((), (("enableIamTestHook", "true"),), (("allowDebugTrace", "true"),)):
        for method in resources(synth(context)["AppStack"], "AWS::ApiGateway::Method").values():
            assert method["Properties"]["AuthorizationType"] != "NONE"


def test_stage_throttling_and_access_logs(template) -> None:
    stage = only(template, "AWS::ApiGateway::Stage")["Properties"]
    settings = stage["MethodSettings"][0]
    assert settings["ThrottlingRateLimit"] == 10
    assert settings["ThrottlingBurstLimit"] == 20
    assert settings["DataTraceEnabled"] is False
    log_format = json.loads(stage["AccessLogSetting"]["Format"])
    assert {"requestId", "status", "latency", "caller"} <= set(log_format)
    rendered = json.dumps(log_format).lower()
    assert "body" not in rendered and "$input" not in rendered


def test_request_validator(template) -> None:
    validator = only(template, "AWS::ApiGateway::RequestValidator")
    assert validator["Properties"]["ValidateRequestBody"] is True


def _request_schema(template) -> dict:
    return only(template, "AWS::ApiGateway::Model")["Properties"]["Schema"]


def test_iam_test_hook_flag(template) -> None:
    hooked = synth((("enableIamTestHook", "true"),))["AppStack"]
    assert _function(hooked)["Properties"]["Environment"]["Variables"]["ENABLE_IAM_TEST_HOOK"] == "true"
    assert "iamTestHook" in _request_schema(hooked)["properties"]
    assert "iamTestHook" not in _request_schema(template)["properties"]


def test_schema_rejects_unknown_fields(template) -> None:
    schema = _request_schema(template)
    assert schema["additionalProperties"] is False
    assert set(schema["properties"]) == {"message", "system", "debugTrace"}
