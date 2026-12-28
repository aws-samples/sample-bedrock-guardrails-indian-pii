"""LoggingStack assertion tests (R10.1-R10.9, R13.4; C46-C48, C50, C55)."""

from __future__ import annotations

import json

import pytest

from tests.unit.stack_helpers import TEST_ACCOUNT, only, resources, synth
from tests.unit.test_patterns import POST_CWL


@pytest.fixture(scope="module")
def template():
    return synth()["LoggingStack"]


def _invocation_log_group(template) -> tuple[str, dict]:
    for logical_id, res in resources(template, "AWS::Logs::LogGroup").items():
        if res["Properties"].get("LogGroupName") == "/bedrock/invocation-logs/indian-pii":
            return logical_id, res
    raise AssertionError("invocation log group not found")


@pytest.mark.claim("C47")
def test_log_group_kms_and_retention(template) -> None:
    _, group = _invocation_log_group(template)
    assert "KmsKeyId" in group["Properties"]
    assert group["Properties"]["RetentionInDays"] == 365
    assert group["DeletionPolicy"] == "Delete"


def test_logs_key_policy_allows_cloudwatch_logs(template) -> None:
    keys = resources(template, "AWS::KMS::Key")
    key = next(iter(keys.values()))
    assert key["Properties"]["EnableKeyRotation"] is True
    statements = key["Properties"]["KeyPolicy"]["Statement"]
    logs_stmt = next(s for s in statements if s.get("Sid") == "AllowCloudWatchLogs")
    assert logs_stmt["Principal"] == {"Service": "logs.ap-south-1.amazonaws.com"}
    assert "kms:EncryptionContext:aws:logs:arn" in logs_stmt["Condition"]["ArnLike"]


@pytest.mark.claim("C49")
def test_data_protection_policy(template) -> None:
    _, group = _invocation_log_group(template)
    policy = group["Properties"]["DataProtectionPolicy"]
    identifiers = policy["Configuration"]["CustomDataIdentifier"]
    assert {i["Name"]: i["Regex"] for i in identifiers} == POST_CWL
    operations = [list(s["Operation"]) for s in policy["Statement"]]
    assert ["Audit"] in operations and ["Deidentify"] in operations
    for statement in policy["Statement"]:
        assert statement["DataIdentifier"] == list(POST_CWL)


@pytest.mark.claim("C50")
def test_custom_resource_depends_on_log_group(template) -> None:
    log_group_id, _ = _invocation_log_group(template)
    custom = only(template, "Custom::BedrockInvocationLogging")
    assert log_group_id in custom["DependsOn"]
    assert custom["Properties"]["Overwrite"] == "false"


def test_overwrite_context_passes_through() -> None:
    template = synth((("overwriteInvocationLogging", "true"),))["LoggingStack"]
    assert only(template, "Custom::BedrockInvocationLogging")["Properties"]["Overwrite"] == "true"


def test_invocation_logging_can_be_turned_off() -> None:
    template = synth((("enableInvocationLogging", False),))["LoggingStack"]
    assert resources(template, "Custom::BedrockInvocationLogging") == {}


def test_logging_role_trust_conditions(template) -> None:
    for role in resources(template, "AWS::IAM::Role").values():
        statement = role["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]
        if statement["Principal"] == {"Service": "bedrock.amazonaws.com"}:
            condition = statement["Condition"]
            assert condition["StringEquals"]["aws:SourceAccount"] == TEST_ACCOUNT
            assert condition["ArnLike"]["aws:SourceArn"] == f"arn:aws:bedrock:ap-south-1:{TEST_ACCOUNT}:*"
            return
    raise AssertionError("Bedrock logging role not found")


@pytest.mark.claim("C46")
def test_reader_policy_denies_unmask(template) -> None:
    policy = only(template, "AWS::IAM::ManagedPolicy")
    statements = policy["Properties"]["PolicyDocument"]["Statement"]
    deny = next(s for s in statements if s["Effect"] == "Deny")
    assert deny["Action"] == "logs:Unmask"
    allowed = json.dumps([s for s in statements if s["Effect"] == "Allow"])
    assert "logs:Unmask" not in allowed


@pytest.mark.claim("C55")
def test_retain_data_toggles_removal_policies() -> None:
    template = synth((("retainData", "true"),))["LoggingStack"]
    _, group = _invocation_log_group(template)
    assert group["DeletionPolicy"] == "Retain"
    assert all(k["DeletionPolicy"] == "Retain" for k in resources(template, "AWS::KMS::Key").values())


def test_retention_is_configurable() -> None:
    template = synth((("logRetentionDays", 731),))["LoggingStack"]
    _, group = _invocation_log_group(template)
    assert group["Properties"]["RetentionInDays"] == 731
