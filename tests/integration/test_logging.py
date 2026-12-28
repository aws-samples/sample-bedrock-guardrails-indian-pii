"""Model invocation logging and the data protection policy (C44, C45, C49, C51).

The default (masked) view is read without ``unmask``. One test reads with ``unmask=True``
using the deployer's credentials to confirm ``logs:Unmask`` reveals values. It compares
values in memory and never prints them.
"""

from __future__ import annotations

import json
import time
import uuid
from typing import Any

import pytest

from tests.conftest import FIXTURES
from tests.integration.conftest import MODEL_ID

pytestmark = pytest.mark.integration

PAN = FIXTURES["pan"]["lower"]
AADHAAR = FIXTURES["aadhaar"]["spaced"]
VID = FIXTURES["vid"]
LOG_GROUP = "/bedrock/invocation-logs/indian-pii"


def _find_event(logs_client: Any, marker: str, unmask: bool = False, timeout: int = 300) -> dict:
    """Poll the invocation log group for the event that contains ``marker``."""
    deadline = time.monotonic() + timeout
    start_ms = int((time.time() - 900) * 1000)
    while time.monotonic() < deadline:
        streams = logs_client.describe_log_streams(
            logGroupName=LOG_GROUP, orderBy="LastEventTime", descending=True, limit=5)["logStreams"]
        for stream in streams:
            events = logs_client.get_log_events(
                logGroupName=LOG_GROUP, logStreamName=stream["logStreamName"], startTime=start_ms,
                startFromHead=False, unmask=unmask)["events"]
            for event in events:
                if marker in event["message"]:
                    return json.loads(event["message"])
        time.sleep(10)
    raise TimeoutError(f"No invocation log event with marker within {timeout} seconds")


def _converse(runtime: Any, guardrail: tuple[str, str], marker: str, trace: str) -> None:
    gid, version = guardrail
    response = runtime.converse(
        modelId=MODEL_ID, inferenceConfig={"temperature": 0},
        messages=[{"role": "user", "content": [{"text": f"Test {marker}. Reply with OK only."}]}],
        system=[{"text": f"Test record: PAN {PAN}. Aadhaar {AADHAAR}. VID {VID}."}],
        guardrailConfig={"guardrailIdentifier": gid, "guardrailVersion": version, "trace": trace},
    )
    response.pop("trace", None)


@pytest.fixture(scope="module")
def logged(runtime, guardrail, logs_client) -> dict[str, dict]:
    """Make one Converse call with trace on and one with trace off, then read both log entries."""
    markers = {"on": f"mk{uuid.uuid4().hex[:10]}", "off": f"mk{uuid.uuid4().hex[:10]}"}
    _converse(runtime, guardrail, markers["on"], "enabled")
    _converse(runtime, guardrail, markers["off"], "disabled")
    return {
        "on": _find_event(logs_client, markers["on"]),
        "off": _find_event(logs_client, markers["off"]),
        "off_unmasked": _find_event(logs_client, markers["off"], unmask=True),
    }


@pytest.mark.claim("C44")
@pytest.mark.claim("C51")
def test_input_holds_original_request(logged, observe) -> None:
    raw = json.dumps(logged["off_unmasked"]["input"])
    assert PAN in raw and AADHAAR in raw and VID in raw  # compared in memory, never printed
    observe("unmasked_input_contains_originals", True)


@pytest.mark.claim("C49")
@pytest.mark.claim("C51")
def test_default_view_is_masked(logged, observe) -> None:
    for key in ("on", "off"):
        raw = json.dumps(logged[key])
        for value in (PAN, AADHAAR, VID):
            assert value not in raw
    observe("masked_input_excerpt", "*" in json.dumps(logged["off"]["input"]))


@pytest.mark.observational
@pytest.mark.claim("C45")
def test_trace_appears_only_when_enabled(logged, observe) -> None:
    on_output = logged["on"].get("output", {}).get("outputBodyJson", {})
    off_output = logged["off"].get("output", {}).get("outputBodyJson", {})
    observe("trace_on_has_trace", "trace" in on_output)
    observe("trace_off_has_trace", "trace" in off_output)
    assert "trace" in on_output
    assert "trace" not in off_output


@pytest.mark.claim("C45")
def test_logged_output_has_no_original_values(logged) -> None:
    output = json.dumps(logged["off_unmasked"].get("output", {}).get("outputBodyJson", {}).get("output", {}))
    for value in (PAN, AADHAAR, VID):
        assert value not in output


@pytest.mark.claim("C49")
def test_masking_of_nested_and_escaped_json(logs_client, observe) -> None:
    """Write invocation-log-shaped events to a test stream and read the default view."""
    stream = f"test-{uuid.uuid4().hex[:8]}"
    logs_client.create_log_stream(logGroupName=LOG_GROUP, logStreamName=stream)
    body = {"messages": [{"role": "user", "content": [{"text": f"PAN {PAN} Aadhaar {AADHAAR} VID {VID}"}]}]}
    events = [
        {"timestamp": int(time.time() * 1000), "message": json.dumps({"input": {"inputBodyJson": body}})},
        {"timestamp": int(time.time() * 1000), "message": json.dumps({"input": {"inputBody": json.dumps(body)}})},
    ]
    try:
        logs_client.put_log_events(logGroupName=LOG_GROUP, logStreamName=stream, logEvents=events)
        deadline = time.monotonic() + 120
        found: list[str] = []
        while time.monotonic() < deadline and len(found) < 2:
            found = [e["message"] for e in logs_client.get_log_events(
                logGroupName=LOG_GROUP, logStreamName=stream, startFromHead=True)["events"]]
            time.sleep(5)
        assert len(found) == 2
        for message in found:
            for value in (PAN, AADHAAR, VID):
                assert value not in message
        observe("events_checked", len(found))
    finally:
        logs_client.delete_log_stream(logGroupName=LOG_GROUP, logStreamName=stream)
