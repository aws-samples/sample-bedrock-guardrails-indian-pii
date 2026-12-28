"""GuardrailStack assertion tests (R1.1-R1.9; C02, C03, C05, C27, C29)."""

from __future__ import annotations

import pytest

from tests.unit.stack_helpers import only, resources, synth
from tests.unit.test_patterns import POST_PATTERNS

FOUR_FIELDS = {"Action": "ANONYMIZE", "InputEnabled": True, "InputAction": "ANONYMIZE",
               "OutputEnabled": True, "OutputAction": "ANONYMIZE"}


@pytest.fixture(scope="module")
def guardrail() -> dict:
    return only(synth()["GuardrailStack"], "AWS::Bedrock::Guardrail")["Properties"]


@pytest.mark.claim("C02")
def test_entities_in_order(guardrail: dict) -> None:
    entities = guardrail["SensitiveInformationPolicyConfig"]["PiiEntitiesConfig"]
    assert [e["Type"] for e in entities] == ["NAME", "PHONE", "EMAIL", "ADDRESS", "AGE"]


@pytest.mark.claim("C03")
def test_regexes_in_order_with_exact_patterns(guardrail: dict) -> None:
    regexes = guardrail["SensitiveInformationPolicyConfig"]["RegexesConfig"]
    assert [(r["Name"], r["Pattern"]) for r in regexes] == list(POST_PATTERNS.items())


@pytest.mark.claim("C04")
def test_all_four_fields_on_every_entry(guardrail: dict) -> None:
    policy = guardrail["SensitiveInformationPolicyConfig"]
    for entry in policy["PiiEntitiesConfig"] + policy["RegexesConfig"]:
        for key, value in FOUR_FIELDS.items():
            assert entry[key] == value, (entry.get("Type") or entry.get("Name"), key)


def test_name_messages_and_kms(guardrail: dict) -> None:
    assert guardrail["Name"] == "indian-personal-data"
    assert guardrail["BlockedInputMessaging"] == "This request can't be processed."
    assert guardrail["BlockedOutputsMessaging"] == "This response can't be shown."
    assert "KmsKeyArn" in guardrail


@pytest.mark.claim("C27")
@pytest.mark.claim("C29")
@pytest.mark.parametrize(
    "key",
    ["CrossRegionConfig", "ContentPolicyConfig", "TopicPolicyConfig", "WordPolicyConfig",
     "ContextualGroundingPolicyConfig", "AutomatedReasoningPolicyConfig"],
)
def test_no_cross_region_or_tiered_policies(guardrail: dict, key: str) -> None:
    assert key not in guardrail


@pytest.mark.claim("C05")
def test_numbered_version_published() -> None:
    template = synth()["GuardrailStack"]
    version = only(template, "AWS::Bedrock::GuardrailVersion")
    assert "GuardrailIdentifier" in version["Properties"]
    outputs = template.find_outputs("*")
    assert {"GuardrailId", "GuardrailArn", "GuardrailVersion", "GuardrailVersionArn"} <= set(outputs)


def test_key_rotation_and_destroy_by_default() -> None:
    key = only(synth()["GuardrailStack"], "AWS::KMS::Key")
    assert key["Properties"]["EnableKeyRotation"] is True
    assert key["Properties"]["PendingWindowInDays"] == 7
    assert key["DeletionPolicy"] == "Delete"


def test_guardrail_name_configurable() -> None:
    template = synth((("guardrailName", "custom-name"),))["GuardrailStack"]
    assert only(template, "AWS::Bedrock::Guardrail")["Properties"]["Name"] == "custom-name"


@pytest.mark.claim("C07")
def test_relaxed_first_digit_changes_pattern_and_version() -> None:
    strict = synth()["GuardrailStack"]
    relaxed = synth((("aadhaarFirstDigit", "relaxed"),))["GuardrailStack"]
    pattern = only(relaxed, "AWS::Bedrock::Guardrail")["Properties"]["SensitiveInformationPolicyConfig"]["RegexesConfig"][0]["Pattern"]
    assert pattern.startswith(r"\b[0-9]")
    assert set(resources(strict, "AWS::Bedrock::GuardrailVersion")) != set(resources(relaxed, "AWS::Bedrock::GuardrailVersion"))


def test_policy_change_needs_no_export_changes() -> None:
    """F01: a new policy hash must not change a CloudFormation export that AppStack imports."""
    import json

    for context in ((), (("aadhaarFirstDigit", "relaxed"),), (("useRestrictedUpi", "true"),)):
        templates = synth(context)
        guardrail = templates["GuardrailStack"].to_json()
        app = json.dumps(templates["AppStack"].to_json())
        assert not any("Export" in output for output in guardrail.get("Outputs", {}).values())
        assert "Fn::ImportValue" not in app
        assert "Fn::GetStackOutput" in app


def test_old_versions_kept_until_guardrail_deleted() -> None:
    version = only(synth()["GuardrailStack"], "AWS::Bedrock::GuardrailVersion")
    assert version["DeletionPolicy"] == "Retain"
    assert version["UpdateReplacePolicy"] == "Retain"
