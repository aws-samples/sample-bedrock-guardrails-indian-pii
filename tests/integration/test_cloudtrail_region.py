"""CloudTrail records the inference Region on Converse events (C54). Polls up to 15 minutes."""

from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from tests.integration.conftest import MODEL_ID

pytestmark = [pytest.mark.integration, pytest.mark.slow]


@pytest.mark.observational
@pytest.mark.claim("C54")
def test_converse_event_records_india_inference_region(session, runtime, guardrail, observe) -> None:
    gid, version = guardrail
    marker = f"ct{uuid.uuid4().hex[:12]}"
    started = datetime.now(timezone.utc) - timedelta(minutes=1)
    response = runtime.converse(
        modelId=MODEL_ID,
        messages=[{"role": "user", "content": [{"text": f"Test {marker}. Reply with OK only."}]}],
        guardrailConfig={"guardrailIdentifier": gid, "guardrailVersion": version, "trace": "disabled"},
    )
    request_id = response["ResponseMetadata"]["RequestId"]
    cloudtrail = session.client("cloudtrail")
    deadline = time.monotonic() + 15 * 60
    event = None
    while time.monotonic() < deadline and event is None:
        pages = cloudtrail.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "Converse"}],
            StartTime=started,
        )
        for page in pages:
            for item in page["Events"]:
                detail = json.loads(item["CloudTrailEvent"])
                if detail.get("requestID") == request_id:
                    event = detail
                    break
            if event:
                break
        if event is None:
            time.sleep(30)
    assert event is not None, "Converse event not found in CloudTrail within 15 minutes"
    region = event.get("additionalEventData", {}).get("inferenceRegion")
    observe("inferenceRegion", region)
    assert region in {"ap-south-1", "ap-south-2"}
    assert marker not in json.dumps(event)
