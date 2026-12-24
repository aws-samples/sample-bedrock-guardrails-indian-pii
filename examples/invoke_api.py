#!/usr/bin/env python3
"""Call the IAM-authorized API with a SigV4-signed request.

Usage:
    python examples/invoke_api.py "Look up customer C-1001 and tell me their PAN."
    python examples/invoke_api.py --url https://.../v1/chat "My PAN is ABCPE1234F"

The caller needs ``execute-api:Invoke`` on the API. Use synthetic data only.
"""

from __future__ import annotations

import argparse
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest

REGION = "ap-south-1"


def api_url(region: str = REGION) -> str:
    """Read the ``ApiUrl`` output from AppStack."""
    stacks = boto3.client("cloudformation", region_name=region).describe_stacks(StackName="AppStack")
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stacks["Stacks"][0]["Outputs"]}
    return outputs["ApiUrl"]


def validate_url(url: str) -> None:
    """Raise ValueError unless ``url`` is an https:// Amazon API Gateway execute-api URL."""
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    if parsed.scheme != "https" or not (host.endswith(".amazonaws.com") and ".execute-api." in host):
        raise ValueError("The API URL must be an https:// execute-api URL, for example https://abc123.execute-api.ap-south-1.amazonaws.com/v1/chat")


def invoke(url: str, body: dict[str, Any], region: str = REGION, timeout: int = 70) -> tuple[int, dict[str, Any]]:
    """Send a SigV4-signed POST and return ``(status, json_body)``."""
    credentials = boto3.Session().get_credentials()
    if credentials is None:
        raise RuntimeError("No AWS credentials found")
    validate_url(url)
    data = json.dumps(body).encode("utf-8")
    request = AWSRequest(method="POST", url=url, data=data, headers={"Content-Type": "application/json"})
    SigV4Auth(credentials.get_frozen_credentials(), "execute-api", region).add_auth(request)
    # validate_url() above allows only https:// API Gateway URLs, so no file:// or custom schemes.
    prepared = urllib.request.Request(url, data=data, headers=dict(request.headers), method="POST")  # nosec B310
    try:
        with urllib.request.urlopen(prepared, timeout=timeout) as response:  # nosec B310 # nosemgrep
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def main() -> None:
    """Parse arguments and print the API response."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("message")
    parser.add_argument("--url", help="API URL (default: the AppStack ApiUrl output)")
    parser.add_argument("--system", help="Optional system text; sent in a guardContent block")
    args = parser.parse_args()
    body: dict[str, Any] = {"message": args.message}
    if args.system:
        body["system"] = args.system
    status, payload = invoke(args.url or api_url(), body)
    print(status)
    print(json.dumps(payload, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
