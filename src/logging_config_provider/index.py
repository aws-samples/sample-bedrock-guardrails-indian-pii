"""Custom resource handler that configures Amazon Bedrock model invocation logging.

No CloudFormation resource type exists for this setting, and it's account- and
Region-wide. The handler checks before it writes:

- Create: if a configuration already exists and ``Overwrite`` isn't ``true``, fail.
  With ``Overwrite``, save the existing configuration to an SSM parameter first.
- Update: no-op when the properties are unchanged. If another configuration has
  replaced ours and ``Overwrite`` isn't ``true``, skip instead of failing, so a
  CloudFormation rollback can't end in ``UPDATE_ROLLBACK_FAILED``.
- Delete: act only if this stack created the configuration and it still points to this
  stack's log group. Restore the saved configuration if one exists; otherwise delete.
"""

from __future__ import annotations

import json
import logging
import os
import time
from typing import Any

import boto3
from botocore.exceptions import ClientError

LOGGER = logging.getLogger()
LOGGER.setLevel(logging.INFO)

CREATED_SUFFIX = ":created"
EXISTS_MESSAGE = (
    "An invocation logging configuration already exists in this account and Region. "
    "Set -c overwriteInvocationLogging=true to replace it."
)
COMPARED_PROPERTIES = ("LogGroupName", "RoleArn", "Overwrite")

_REGION = os.environ.get("AWS_REGION", "ap-south-1")
bedrock = boto3.client("bedrock", region_name=_REGION)
ssm = boto3.client("ssm", region_name=_REGION)


def _truthy(value: Any) -> bool:
    return str(value).lower() == "true"


def _current_config() -> dict[str, Any] | None:
    response = bedrock.get_model_invocation_logging_configuration()
    return response.get("loggingConfig") or None


def _put_config(config: dict[str, Any], attempts: int = 6, delay: float = 10.0) -> None:
    """Write a logging configuration, retrying while a new IAM role propagates."""
    for attempt in range(1, attempts + 1):
        try:
            bedrock.put_model_invocation_logging_configuration(loggingConfig=config)
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code != "ValidationException" or attempt == attempts:
                raise
            LOGGER.info("PutModelInvocationLoggingConfiguration attempt %d failed with %s; retrying", attempt, code)
            time.sleep(delay)


def _put(log_group_name: str, role_arn: str, attempts: int = 6, delay: float = 10.0) -> None:
    """Write this stack's configuration: text delivery to the log group only."""
    _put_config(
        {
            "cloudWatchConfig": {"logGroupName": log_group_name, "roleArn": role_arn},
            "textDataDeliveryEnabled": True,
            "imageDataDeliveryEnabled": False,
            "embeddingDataDeliveryEnabled": False,
            "videoDataDeliveryEnabled": False,
            "audioDataDeliveryEnabled": False,
        },
        attempts,
        delay,
    )


def _points_to(config: dict[str, Any] | None, log_group_name: str) -> bool:
    return bool(config) and (config.get("cloudWatchConfig") or {}).get("logGroupName") == log_group_name


def _save_previous(parameter: str, config: dict[str, Any]) -> None:
    """Save the configuration being replaced, unless an earlier save exists."""
    try:
        ssm.put_parameter(Name=parameter, Value=json.dumps(config), Type="String", Overwrite=False)
        LOGGER.info("Saved the previous invocation logging configuration")
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ParameterAlreadyExists":
            raise


def _load_previous(parameter: str) -> dict[str, Any] | None:
    try:
        return json.loads(ssm.get_parameter(Name=parameter)["Parameter"]["Value"])
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ParameterNotFound":
            return None
        raise


def _delete_previous(parameter: str) -> None:
    try:
        ssm.delete_parameter(Name=parameter)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ParameterNotFound":
            raise


def _delete(physical_id: str, log_group_name: str, parameter: str) -> dict[str, Any]:
    if not physical_id.endswith(CREATED_SUFFIX):
        LOGGER.info("Delete: this stack didn't create the configuration; skipping")
        return {"PhysicalResourceId": physical_id}
    if not _points_to(_current_config(), log_group_name):
        LOGGER.info("Delete: configuration no longer points to this log group; leaving it")
        _delete_previous(parameter)
        return {"PhysicalResourceId": physical_id}
    previous = _load_previous(parameter)
    if previous:
        try:
            _put_config(previous, attempts=3, delay=5.0)
            LOGGER.info("Delete: restored the previous invocation logging configuration")
        except ClientError as exc:
            LOGGER.warning("Delete: couldn't restore the previous configuration (%s); deleting instead",
                           exc.response.get("Error", {}).get("Code", "ClientError"))
            bedrock.delete_model_invocation_logging_configuration()
        _delete_previous(parameter)
    else:
        bedrock.delete_model_invocation_logging_configuration()
        LOGGER.info("Delete: invocation logging configuration removed")
    return {"PhysicalResourceId": physical_id}


def on_event(event: dict[str, Any], _context: Any) -> dict[str, Any]:
    """Handle Create, Update, and Delete events from the AWS CDK provider framework."""
    props = event["ResourceProperties"]
    log_group_name = props["LogGroupName"]
    role_arn = props["RoleArn"]
    parameter = props["PreviousConfigParameter"]
    overwrite = _truthy(props.get("Overwrite", "false"))
    request = event["RequestType"]
    physical_id = event.get("PhysicalResourceId", "")
    created_id = f"invocation-logging:{log_group_name}{CREATED_SUFFIX}"

    if request == "Delete":
        return _delete(physical_id, log_group_name, parameter)

    if request == "Update":
        old = event.get("OldResourceProperties") or {}
        if all(str(old.get(k)) == str(props.get(k)) for k in COMPARED_PROPERTIES):
            LOGGER.info("Update: properties unchanged; nothing to do")
            return {"PhysicalResourceId": physical_id}

    if request not in {"Create", "Update"}:
        raise ValueError(f"Unsupported request type {request}")

    current = _current_config()
    ours = request == "Update" and physical_id.endswith(CREATED_SUFFIX) and _points_to(current, log_group_name)
    if current and not ours:
        if not overwrite:
            if request == "Create":
                raise RuntimeError(EXISTS_MESSAGE)
            LOGGER.warning("Update: another invocation logging configuration is in place; skipping. %s",
                           EXISTS_MESSAGE)
            return {"PhysicalResourceId": physical_id}
        _save_previous(parameter, current)
    _put(log_group_name, role_arn)
    LOGGER.info("%s: invocation logging configured", request)
    return {"PhysicalResourceId": created_id, "Data": {"Created": "true"}}
