"""The boto3 example and the AWS CDK guardrail stay in sync (R2.1-R2.3, C03)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

import boto3
import pytest

from tests.unit.stack_helpers import only, synth
from tests.unit.test_patterns import POST_PATTERNS

EXAMPLE = Path(__file__).resolve().parents[2] / "examples" / "create_guardrail.py"


def _load_example() -> Any:
    spec = importlib.util.spec_from_file_location("create_guardrail", EXAMPLE)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _pascal(value: Any) -> Any:
    """Convert camelCase keys to PascalCase, as in CloudFormation."""
    if isinstance(value, dict):
        return {k[0].upper() + k[1:]: _pascal(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_pascal(v) for v in value]
    return value


@pytest.mark.claim("C03")
def test_example_matches_post_excerpt() -> None:
    request = _load_example().build_request()
    mask = {"action": "ANONYMIZE", "inputEnabled": True, "inputAction": "ANONYMIZE",
            "outputEnabled": True, "outputAction": "ANONYMIZE"}
    expected = {
        "name": "indian-personal-data",
        "blockedInputMessaging": "This request can't be processed.",
        "blockedOutputsMessaging": "This response can't be shown.",
        "sensitiveInformationPolicyConfig": {
            "piiEntitiesConfig": [{"type": t, **mask} for t in ["NAME", "PHONE", "EMAIL", "ADDRESS", "AGE"]],
            "regexesConfig": [{"name": n, "pattern": p, **mask} for n, p in POST_PATTERNS.items()],
        },
    }
    assert request == expected


@pytest.mark.claim("C03")
def test_example_matches_cdk_template() -> None:
    request = _pascal(_load_example().build_request())
    props = only(synth()["GuardrailStack"], "AWS::Bedrock::Guardrail")["Properties"]
    for key in ("Name", "BlockedInputMessaging", "BlockedOutputsMessaging"):
        assert request[key] == props[key]
    cdk_policy = props["SensitiveInformationPolicyConfig"]
    example_policy = request["SensitiveInformationPolicyConfig"]
    assert example_policy["PiiEntitiesConfig"] == cdk_policy["PiiEntitiesConfig"]
    # The CDK stack adds a description to each regex; compare the shared keys.
    stripped = [{k: v for k, v in r.items() if k != "Description"} for r in cdk_policy["RegexesConfig"]]
    assert example_policy["RegexesConfig"] == stripped


def test_example_request_is_valid_for_the_pinned_sdk() -> None:
    from botocore.validate import validate_parameters

    client = boto3.client("bedrock", region_name="ap-south-1")
    shape = client.meta.service_model.operation_model("CreateGuardrail").input_shape
    validate_parameters(_load_example().build_request(), shape)


class _FakeBedrock:
    """Returns a scripted sequence of guardrail statuses."""

    def __init__(self, statuses: list[str]) -> None:
        self.statuses = statuses
        self.calls = 0

    def get_guardrail(self, guardrailIdentifier: str) -> dict:
        status = self.statuses[min(self.calls, len(self.statuses) - 1)]
        self.calls += 1
        return {"status": status}


def test_publish_waits_until_ready() -> None:
    fake = _FakeBedrock(["CREATING", "CREATING", "READY"])
    _load_example().wait_until_ready(fake, "gr-1", delay=0)
    assert fake.calls == 3


def test_publish_wait_raises_on_failed_or_timeout() -> None:
    example = _load_example()
    with pytest.raises(RuntimeError):
        example.wait_until_ready(_FakeBedrock(["CREATING", "FAILED"]), "gr-1", delay=0)
    with pytest.raises(TimeoutError):
        example.wait_until_ready(_FakeBedrock(["CREATING"]), "gr-1", timeout=0, delay=0)
