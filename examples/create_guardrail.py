#!/usr/bin/env python3
"""Create the guardrail from the blog post with boto3, without the AWS CDK.

The request matches the post's excerpt key for key. Entity types and regex patterns
come from ``config/patterns.yaml``, the same source the AWS CDK stack uses.

Usage:
    python examples/create_guardrail.py [--name indian-personal-data] [--publish-version]
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pii_filter.patterns import load_patterns  # noqa: E402

REGION = "ap-south-1"
MASK = {"action": "ANONYMIZE", "inputEnabled": True, "inputAction": "ANONYMIZE",
        "outputEnabled": True, "outputAction": "ANONYMIZE"}


def build_request(name: str = "indian-personal-data", aadhaar_first_digit: str = "strict") -> dict[str, Any]:
    """Return the ``create_guardrail`` keyword arguments from the post's excerpt."""
    patterns = load_patterns(aadhaar_first_digit)
    return {
        "name": name,
        "blockedInputMessaging": "This request can't be processed.",
        "blockedOutputsMessaging": "This response can't be shown.",
        # No crossRegionConfig, so guardrail cross-Region inference stays off
        "sensitiveInformationPolicyConfig": {
            "piiEntitiesConfig": [{"type": t, **MASK} for t in patterns.entities],
            "regexesConfig": [{"name": r.name, "pattern": r.pattern, **MASK} for r in patterns.regexes],
        },
    }


def main() -> None:
    """Create the guardrail, print its ID, and optionally publish a numbered version."""
    import boto3

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", default="indian-personal-data")
    parser.add_argument("--publish-version", action="store_true", help="Publish a numbered version")
    args = parser.parse_args()

    bedrock = boto3.client("bedrock", region_name=REGION)
    guardrail = bedrock.create_guardrail(**build_request(args.name))
    print(f"Guardrail ID: {guardrail['guardrailId']}")
    if args.publish_version:
        wait_until_ready(bedrock, guardrail["guardrailId"])
        version = bedrock.create_guardrail_version(guardrailIdentifier=guardrail["guardrailId"])
        print(f"Guardrail version: {version['version']}")


def wait_until_ready(bedrock: Any, guardrail_id: str, timeout: float = 120.0, delay: float = 2.0) -> None:
    """Poll GetGuardrail until the guardrail is READY; raise if it fails or times out."""
    deadline = time.monotonic() + timeout
    while True:
        status = bedrock.get_guardrail(guardrailIdentifier=guardrail_id)["status"]
        if status == "READY":
            print("Guardrail status: READY")
            return
        if status == "FAILED":
            raise RuntimeError(f"Guardrail {guardrail_id} failed to create")
        if time.monotonic() >= deadline:
            raise TimeoutError(f"Guardrail {guardrail_id} wasn't READY after {timeout:.0f} seconds (status {status})")
        time.sleep(delay)


if __name__ == "__main__":
    main()
