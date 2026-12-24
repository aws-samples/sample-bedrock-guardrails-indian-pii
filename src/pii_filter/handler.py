"""AWS Lambda entry point for the Amazon API Gateway proxy integration.

Request body: ``{"message": str, "system": str | null, "debugTrace": bool}``.
The handler never echoes input in errors and never logs payloads.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from pii_filter import converse_flow
from pii_filter.safe_logging import get_logger, log_event
from pii_filter.settings import load_settings

logging.getLogger().setLevel(logging.INFO)
get_logger()


def _response(status: int, body: dict[str, Any]) -> dict[str, Any]:
    return {
        "statusCode": status,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(body, ensure_ascii=False),
    }


def _request_id(event: dict[str, Any], context: Any) -> str:
    rid = getattr(context, "aws_request_id", "") if context is not None else ""
    return rid or (event.get("requestContext") or {}).get("requestId", "")


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """Handle ``POST /chat``."""
    request_id = _request_id(event, context)
    settings = load_settings()
    try:
        body = json.loads(event.get("body") or "{}")
    except (json.JSONDecodeError, TypeError):
        return _response(400, {"error": "Request body must be JSON.", "requestId": request_id})
    if not isinstance(body, dict):
        return _response(400, {"error": "Request body must be a JSON object.", "requestId": request_id})

    if settings.enable_iam_test_hook and body.get("iamTestHook") in converse_flow.IAM_TEST_HOOK_MODES:
        code = converse_flow.call_without_guardrail(body["iamTestHook"], settings)
        log_event("iam_test_hook", requestId=request_id, errorType=code)
        return _response(200, {"errorCode": code, "requestId": request_id})

    message = body.get("message")
    if not isinstance(message, str) or not message.strip():
        return _response(400, {"error": "Field 'message' is required.", "requestId": request_id})
    if len(message) > settings.max_message_chars:
        return _response(
            400,
            {"error": f"Field 'message' exceeds {settings.max_message_chars} characters.", "requestId": request_id},
        )
    system = body.get("system")
    if system is not None and not isinstance(system, str):
        return _response(400, {"error": "Field 'system' must be a string.", "requestId": request_id})
    debug_trace = bool(body.get("debugTrace")) and settings.allow_debug_trace

    try:
        result = converse_flow.run_conversation(
            message, system, enable_trace=debug_trace, request_id=request_id, settings=settings
        )
    except (ClientError, BotoCoreError) as exc:
        code = exc.response.get("Error", {}).get("Code", "") if isinstance(exc, ClientError) else type(exc).__name__
        log_event("conversation_error", requestId=request_id, errorType=code)
        return _response(500, {"error": "The request couldn't be completed.", "requestId": request_id})
    except (KeyError, ValueError, TypeError) as exc:
        log_event("conversation_error", requestId=request_id, errorType=type(exc).__name__)
        return _response(500, {"error": "The request couldn't be completed.", "requestId": request_id})
    result.pop("trace", None)
    return _response(200, result)
