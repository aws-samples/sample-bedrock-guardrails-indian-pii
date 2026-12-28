"""Invocation logging provider tests with botocore Stubber (R10.7, R10.8; C55; F04, F05)."""

from __future__ import annotations

import json

import pytest
from botocore.stub import ANY, Stubber

from logging_config_provider import index

LOG_GROUP = "/bedrock/invocation-logs/indian-pii"
ROLE = "arn:aws:iam::123456789012:role/logging"
PARAM = "/indian-pii/previous-invocation-logging-config"
OURS = {"cloudWatchConfig": {"logGroupName": LOG_GROUP, "roleArn": ROLE}, "textDataDeliveryEnabled": True}
OTHER = {"cloudWatchConfig": {"logGroupName": "/someone/else", "roleArn": ROLE}, "textDataDeliveryEnabled": True}
CREATED_ID = f"invocation-logging:{LOG_GROUP}:created"


def _props(overwrite: str = "false", role: str = ROLE) -> dict:
    return {"LogGroupName": LOG_GROUP, "RoleArn": role, "Overwrite": overwrite, "PreviousConfigParameter": PARAM}


def _event(request: str, overwrite: str = "false", physical: str | None = None, old: dict | None = None) -> dict:
    event = {"RequestType": request, "ResourceProperties": _props(overwrite)}
    if physical is not None:
        event["PhysicalResourceId"] = physical
    if old is not None:
        event["OldResourceProperties"] = old
    return event


@pytest.fixture
def stub():
    with Stubber(index.bedrock) as bedrock, Stubber(index.ssm) as ssm:
        yield bedrock, ssm
        bedrock.assert_no_pending_responses()
        ssm.assert_no_pending_responses()


def test_create_without_existing_config(stub) -> None:
    bedrock, _ = stub
    bedrock.add_response("get_model_invocation_logging_configuration", {})
    bedrock.add_response("put_model_invocation_logging_configuration", {}, {"loggingConfig": ANY})
    assert index.on_event(_event("Create"), None)["PhysicalResourceId"] == CREATED_ID


def test_existing_config_without_overwrite_fails(stub) -> None:
    bedrock, _ = stub
    bedrock.add_response("get_model_invocation_logging_configuration", {"loggingConfig": OTHER})
    with pytest.raises(RuntimeError, match="overwriteInvocationLogging=true"):
        index.on_event(_event("Create"), None)


@pytest.mark.claim("C55")
def test_overwrite_saves_previous_config(stub) -> None:
    bedrock, ssm = stub
    bedrock.add_response("get_model_invocation_logging_configuration", {"loggingConfig": OTHER})
    ssm.add_response("put_parameter", {"Version": 1},
                     {"Name": PARAM, "Value": json.dumps(OTHER), "Type": "String", "Overwrite": False})
    bedrock.add_response("put_model_invocation_logging_configuration", {}, {"loggingConfig": ANY})
    assert index.on_event(_event("Create", overwrite="true"), None)["PhysicalResourceId"] == CREATED_ID


def test_put_sets_text_delivery_only(stub) -> None:
    bedrock, _ = stub
    bedrock.add_response("get_model_invocation_logging_configuration", {})
    bedrock.add_response(
        "put_model_invocation_logging_configuration",
        {},
        {"loggingConfig": {
            "cloudWatchConfig": {"logGroupName": LOG_GROUP, "roleArn": ROLE},
            "textDataDeliveryEnabled": True, "imageDataDeliveryEnabled": False,
            "embeddingDataDeliveryEnabled": False, "videoDataDeliveryEnabled": False,
            "audioDataDeliveryEnabled": False,
        }},
    )
    index.on_event(_event("Create"), None)


def test_update_with_unchanged_properties_is_noop(stub) -> None:
    # F04: no AWS calls, even if another configuration replaced ours.
    result = index.on_event(_event("Update", physical=CREATED_ID, old=_props()), None)
    assert result["PhysicalResourceId"] == CREATED_ID


def test_update_of_own_config_rewrites(stub) -> None:
    bedrock, _ = stub
    bedrock.add_response("get_model_invocation_logging_configuration", {"loggingConfig": OURS})
    bedrock.add_response("put_model_invocation_logging_configuration", {}, {"loggingConfig": ANY})
    index.on_event(_event("Update", physical=CREATED_ID, old=_props(role="arn:aws:iam::123456789012:role/old")), None)


def test_update_with_foreign_config_skips_instead_of_failing(stub) -> None:
    # F04: a rollback Update hits the same path, so it must not raise.
    bedrock, _ = stub
    bedrock.add_response("get_model_invocation_logging_configuration", {"loggingConfig": OTHER})
    result = index.on_event(
        _event("Update", physical=CREATED_ID, old=_props(role="arn:aws:iam::123456789012:role/old")), None)
    assert result["PhysicalResourceId"] == CREATED_ID


@pytest.mark.claim("C55")
def test_delete_skipped_when_not_created(stub) -> None:
    assert index.on_event(_event("Delete", physical="some-request-id"), None)["PhysicalResourceId"] == "some-request-id"


@pytest.mark.claim("C55")
def test_delete_skipped_when_config_changed(stub) -> None:
    bedrock, ssm = stub
    bedrock.add_response("get_model_invocation_logging_configuration", {"loggingConfig": OTHER})
    ssm.add_response("delete_parameter", {}, {"Name": PARAM})
    index.on_event(_event("Delete", physical=CREATED_ID), None)


@pytest.mark.claim("C55")
def test_delete_removes_own_config_when_nothing_saved(stub) -> None:
    bedrock, ssm = stub
    bedrock.add_response("get_model_invocation_logging_configuration", {"loggingConfig": OURS})
    ssm.add_client_error("get_parameter", service_error_code="ParameterNotFound")
    bedrock.add_response("delete_model_invocation_logging_configuration", {})
    index.on_event(_event("Delete", physical=CREATED_ID), None)


@pytest.mark.claim("C55")
def test_delete_restores_saved_config(stub) -> None:
    # F05: the configuration replaced under overwrite comes back on destroy.
    bedrock, ssm = stub
    bedrock.add_response("get_model_invocation_logging_configuration", {"loggingConfig": OURS})
    ssm.add_response("get_parameter", {"Parameter": {"Name": PARAM, "Value": json.dumps(OTHER)}}, {"Name": PARAM})
    bedrock.add_response("put_model_invocation_logging_configuration", {}, {"loggingConfig": OTHER})
    ssm.add_response("delete_parameter", {}, {"Name": PARAM})
    index.on_event(_event("Delete", physical=CREATED_ID), None)


def test_delete_falls_back_when_restore_fails(stub, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(index.time, "sleep", lambda _s: None)
    bedrock, ssm = stub
    bedrock.add_response("get_model_invocation_logging_configuration", {"loggingConfig": OURS})
    ssm.add_response("get_parameter", {"Parameter": {"Name": PARAM, "Value": json.dumps(OTHER)}}, {"Name": PARAM})
    bedrock.add_client_error("put_model_invocation_logging_configuration", service_error_code="AccessDeniedException")
    bedrock.add_response("delete_model_invocation_logging_configuration", {})
    ssm.add_response("delete_parameter", {}, {"Name": PARAM})
    index.on_event(_event("Delete", physical=CREATED_ID), None)


def test_put_retries_validation_errors(stub, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(index.time, "sleep", lambda _s: None)
    bedrock, _ = stub
    bedrock.add_client_error("put_model_invocation_logging_configuration", service_error_code="ValidationException")
    bedrock.add_response("put_model_invocation_logging_configuration", {}, {"loggingConfig": ANY})
    index._put(LOG_GROUP, ROLE)
