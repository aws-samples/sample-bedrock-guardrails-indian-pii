"""Sample agent tool that returns a synthetic customer record.

The record holds a fake PAN, a fake Aadhaar number, and a fake phone number, so the
tool path shows ApplyGuardrail masking tool output before it reaches the model. All
values are synthetic and fail the Aadhaar checksum. ``tests/data/fixtures.yaml`` holds
the same record, and a unit test keeps the two in sync.
"""

from __future__ import annotations

import json
from typing import Any

SYNTHETIC_CUSTOMERS: dict[str, dict[str, str]] = {
    "C-1001": {
        "name": "Ravi Kumar Sharma",
        "pan": "ABCPE1234F",
        "aadhaar": "2345 6789 0123",
        "phone": "+91 98765 43210",
    },
}

TOOL_NAME = "lookup_customer"

TOOL_SPEC: dict[str, Any] = {
    "toolSpec": {
        "name": TOOL_NAME,
        "description": "Look up a customer record by customer ID, for example C-1001.",
        "inputSchema": {
            "json": {
                "type": "object",
                "properties": {
                    "customer_id": {"type": "string", "description": "Customer ID, for example C-1001"}
                },
                "required": ["customer_id"],
            }
        },
    }
}


def lookup_customer(customer_id: str) -> str:
    """Return the synthetic customer record for ``customer_id`` as JSON text."""
    record = SYNTHETIC_CUSTOMERS.get(customer_id)
    if record is None:
        return json.dumps({"error": "customer not found"})
    return json.dumps(record, ensure_ascii=False)


def run_tool(name: str, tool_input: dict[str, Any]) -> str:
    """Dispatch a tool call from the model."""
    if name == TOOL_NAME:
        return lookup_customer(str(tool_input.get("customer_id", "")))
    return json.dumps({"error": f"unknown tool {name}"})
