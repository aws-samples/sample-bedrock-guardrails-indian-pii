#!/usr/bin/env python3
"""Reproduce claim C31: Devanagari digit ranges in Guardrails regex filters.

Creates two temporary guardrails in ap-south-1, runs synthetic samples through
ApplyGuardrail, prints masked output only, and deletes the guardrails on exit.
Not deployed; run it manually:

    python experiments/devanagari_regex.py

Expected (from the post): a Devanagari range with \\b doesn't match Devanagari digits,
and the same range without \\b matches but partly masks a 13-digit number.
"""

from __future__ import annotations

import json
import time
import uuid
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

REGION = "ap-south-1"
REPORT = Path(__file__).resolve().parents[1] / "reports" / "experiment-c31.json"
# Literal Devanagari digits: CreateGuardrail rejected \u escapes in testing.
DEV_LITERAL = "[०-९]"
WITH_BOUNDARY = rf"\b{DEV_LITERAL}{{4}}(?:[ -]?{DEV_LITERAL}{{4}}){{2}}\b"
WITHOUT_BOUNDARY = rf"{DEV_LITERAL}{{4}}(?:[ -]?{DEV_LITERAL}{{4}}){{2}}"
SAMPLES = {
    "devanagari_aadhaar": "मेरा आधार नंबर २३४५ ६७८९ ०१२३ है",
    "devanagari_thirteen": "मेरा ऑर्डर नंबर १२३४५६७८९०१२३ है",
}
MASK = {"action": "ANONYMIZE", "inputEnabled": True, "inputAction": "ANONYMIZE",
        "outputEnabled": True, "outputAction": "ANONYMIZE"}


def create(bedrock, pattern: str, created: list[str]) -> str:
    """Create a temporary guardrail with one Devanagari regex and wait for READY."""
    gid = bedrock.create_guardrail(
        name=f"exp-devanagari-{uuid.uuid4().hex[:8]}",
        blockedInputMessaging="Blocked.", blockedOutputsMessaging="Blocked.",
        sensitiveInformationPolicyConfig={"regexesConfig": [{"name": "IN_AADHAAR", "pattern": pattern, **MASK}]},
    )["guardrailId"]
    # Record the ID before polling, so a timeout or failure still deletes it.
    created.append(gid)
    for _ in range(30):
        status = bedrock.get_guardrail(guardrailIdentifier=gid)["status"]
        if status == "READY":
            return gid
        if status == "FAILED":
            raise RuntimeError(f"Temporary guardrail {gid} failed")
        time.sleep(2)
    raise TimeoutError(gid)


def main() -> None:
    """Run the experiment and print a JSON summary with masked output only."""
    bedrock = boto3.client("bedrock", region_name=REGION)
    runtime = boto3.client("bedrock-runtime", region_name=REGION)
    created: list[str] = []
    results: dict[str, dict[str, str]] = {}
    try:
        for label, pattern in (("with_boundary", WITH_BOUNDARY), ("without_boundary", WITHOUT_BOUNDARY)):
            gid = create(bedrock, pattern, created)
            results[label] = {}
            for key, text in SAMPLES.items():
                result = runtime.apply_guardrail(guardrailIdentifier=gid, guardrailVersion="DRAFT",
                                                 source="INPUT", content=[{"text": {"text": text}}])
                masked = "".join(o["text"] for o in result["outputs"]) if result["action"] == "GUARDRAIL_INTERVENED" else "(not masked)"
                # Replace any remaining Devanagari digits so no number is printed.
                results[label][key] = "".join("#" if "\u0966" <= c <= "\u096f" else c for c in masked)
    finally:
        for gid in created:
            try:
                bedrock.delete_guardrail(guardrailIdentifier=gid)
            except ClientError:
                pass
    print(json.dumps(results, ensure_ascii=False, indent=2))
    with_ok = all(v == "(not masked)" for v in results["with_boundary"].values())
    partial = "{IN_AADHAAR}" in results["without_boundary"]["devanagari_aadhaar"] and \
        results["without_boundary"]["devanagari_thirteen"] not in {"(not masked)", "मेरा ऑर्डर नंबर {IN_AADHAAR} है"}
    print(f"C31 with \\b not matched: {with_ok}; without \\b partial masking: {partial}")
    REPORT.parent.mkdir(exist_ok=True)
    REPORT.write_text(json.dumps({
        "claim": "C31", "passed": with_ok and partial, "results": results,
        "date": time.strftime("%Y-%m-%d", time.gmtime()),
    }, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
