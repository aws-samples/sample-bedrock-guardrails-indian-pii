"""Guardrail enforcement through IAM (C57).

Needs a deployment with ``-c enableIamTestHook=true``. The test-only hook makes the
function call Converse without the required guardrail and return the error code.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "examples"))

pytestmark = pytest.mark.integration


@pytest.mark.claim("C57")
@pytest.mark.parametrize("mode", ["no-guardrail", "draft-version", "other-guardrail"])
def test_converse_without_required_guardrail_is_denied(stack_outputs, observe, mode: str) -> None:
    from invoke_api import invoke

    status, body = invoke(stack_outputs["ApiUrl"], {"message": "hook", "iamTestHook": mode})
    if "errorCode" not in body:
        pytest.skip("Deploy with -c enableIamTestHook=true to run this test")
    observe("errorCode", body["errorCode"])
    assert status == 200
    assert body["errorCode"] == "AccessDeniedException"


def test_default_deployment_rejects_iam_test_hook(stack_outputs, observe) -> None:
    """Without -c enableIamTestHook=true, API Gateway request validation rejects the field."""
    from invoke_api import invoke

    status, body = invoke(stack_outputs["ApiUrl"], {"message": "hook", "iamTestHook": "no-guardrail"})
    if "errorCode" in body:
        pytest.skip("This deployment has the IAM test hook on; deploy without it to run this test")
    observe("status", status)
    assert status == 400
