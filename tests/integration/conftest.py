"""Integration fixtures. Opt in with ``RUN_INTEGRATION=1``; uses ap-south-1 and synthetic data only.

Helpers return entity type names, regex names, and masked text only. Assessments and
traces hold original values and never leave the helper functions.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

import boto3
import pytest
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

from tests.conftest import redact_fixture_values

REGION = "ap-south-1"
MODEL_ID = "in.anthropic.claude-haiku-4-5-20251001-v1:0"
STACKS = ("GuardrailStack", "LoggingStack", "AppStack")
BLOCKED_INPUT = "This request can't be processed."
BLOCKED_OUTPUT = "This response can't be shown."
MASK = {"action": "ANONYMIZE", "inputEnabled": True, "inputAction": "ANONYMIZE",
        "outputEnabled": True, "outputAction": "ANONYMIZE"}


@dataclass
class ApplyResult:
    """ApplyGuardrail result without matched values."""

    action: str
    text: str
    regex_names: list[str] = field(default_factory=list)
    entity_types: list[str] = field(default_factory=list)


@pytest.fixture(scope="session")
def session() -> boto3.Session:
    sess = boto3.Session(region_name=REGION)
    try:
        sess.client("sts").get_caller_identity()
    except (NoCredentialsError, ClientError, BotoCoreError):
        pytest.skip("AWS credentials not available")
    return sess


@pytest.fixture(scope="session")
def stack_outputs(session: boto3.Session) -> dict[str, str]:
    cfn = session.client("cloudformation")
    outputs: dict[str, str] = {}
    for name in STACKS:
        try:
            stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
        except ClientError:
            pytest.skip(f"Stack {name} isn't deployed")
        outputs.update({o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])})
    return outputs


@pytest.fixture(scope="session")
def guardrail(stack_outputs: dict[str, str]) -> tuple[str, str]:
    """The deployed guardrail ID and numbered version."""
    return stack_outputs["GuardrailId"], stack_outputs["GuardrailVersion"]


@pytest.fixture(scope="session")
def runtime(session: boto3.Session) -> Any:
    return session.client("bedrock-runtime")


@pytest.fixture(scope="session")
def bedrock(session: boto3.Session) -> Any:
    return session.client("bedrock")


@pytest.fixture(scope="session")
def comprehend(session: boto3.Session) -> Any:
    return session.client("comprehend")


@pytest.fixture(scope="session")
def logs_client(session: boto3.Session) -> Any:
    return session.client("logs")


def apply_guardrail(runtime: Any, gid: str, version: str, text: str, source: str = "INPUT") -> ApplyResult:
    """Call ApplyGuardrail and return action, joined output text, and names only."""
    result = runtime.apply_guardrail(
        guardrailIdentifier=gid, guardrailVersion=version, source=source,
        content=[{"text": {"text": text}}],
    )
    regex_names: list[str] = []
    entity_types: list[str] = []
    for assessment in result.get("assessments", []):
        policy = assessment.get("sensitiveInformationPolicy") or {}
        regex_names += [r["name"] for r in policy.get("regexes", [])]
        entity_types += [e["type"] for e in policy.get("piiEntities", [])]
    output = "".join(o["text"] for o in result.get("outputs", [])) if result["action"] == "GUARDRAIL_INTERVENED" else text
    return ApplyResult(result["action"], output, regex_names, entity_types)


@pytest.fixture(scope="session")
def apply(runtime: Any) -> Callable[..., ApplyResult]:
    def _apply(gid: str, version: str, text: str, source: str = "INPUT") -> ApplyResult:
        return apply_guardrail(runtime, gid, version, text, source)
    return _apply


@pytest.fixture
def temp_guardrail(bedrock: Any) -> Iterator[Callable[[dict], str]]:
    """Create uniquely named test guardrails (DRAFT version) and delete them afterwards."""
    created: list[str] = []

    def _create(sensitive_policy: dict) -> str:
        response = bedrock.create_guardrail(
            name=f"test-{uuid.uuid4().hex[:8]}",
            blockedInputMessaging=BLOCKED_INPUT,
            blockedOutputsMessaging=BLOCKED_OUTPUT,
            sensitiveInformationPolicyConfig=sensitive_policy,
        )
        gid = response["guardrailId"]
        created.append(gid)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            status = bedrock.get_guardrail(guardrailIdentifier=gid)["status"]
            if status == "READY":
                return gid
            if status == "FAILED":
                raise RuntimeError(f"Temporary guardrail {gid} failed")
            time.sleep(2)
        raise TimeoutError(f"Temporary guardrail {gid} didn't reach READY in 60 seconds")

    try:
        yield _create
    finally:
        for gid in created:
            try:
                bedrock.delete_guardrail(guardrailIdentifier=gid)
            except ClientError:
                pass


@pytest.fixture
def observe(record_property: Callable[[str, Any], None]) -> Callable[[str, Any], None]:
    """Record an observation for the claim report, with fixture values replaced by tokens."""
    def _observe(key: str, value: Any) -> None:
        record_property(key, redact_fixture_values(value) if isinstance(value, str) else value)
    return _observe
