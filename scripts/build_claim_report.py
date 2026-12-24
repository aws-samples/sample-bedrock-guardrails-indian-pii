#!/usr/bin/env python3
"""Build docs/claim-verification.md from a pytest-json-report file.

Usage:
    RUN_INTEGRATION=1 python -m pytest tests --json-report --json-report-file=reports/pytest.json
    python experiments/devanagari_regex.py          # writes reports/experiment-c31.json
    python scripts/build_claim_report.py reports/pytest.json

Each test links to claims with ``@pytest.mark.claim("Cnn")``. Doc-review claims and
manual verifications are listed in ``docs/manual-verifications.yaml``. The script fails
if any claim in the traceability matrix has neither a test nor a review entry.
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "docs" / "claim-verification.md"
MANUAL = ROOT / "docs" / "manual-verifications.yaml"
EXPERIMENT = ROOT / "reports" / "experiment-c31.json"

CLAIMS: dict[str, str] = {
    "C01": "Helps address DPDP Rule 6(1)(a); isn't compliance; not legal advice",
    "C02": "Built-in entities use ML and context; regex matches patterns",
    "C03": "Guardrail config matches the post excerpt",
    "C04": "Entries without all four fields reached READY but masked nothing",
    "C05": "Publish a numbered version for production",
    "C05b": "Regex filters listed as free; built-in entities charged",
    "C06": "Aadhaar pattern: spaced, unspaced, hyphenated; not leading 1, 13 digits, +91 phone",
    "C07": "[2-9] is a heuristic; can relax to [0-9]",
    "C08": "PAN pattern matches both cases",
    "C09": "Without \\b, a 13-digit number left a digit exposed",
    "C10": "No lookaround support",
    "C11": "Up to 30 regexes, 500 characters each",
    "C12": "12-digit bank account matched the Aadhaar pattern",
    "C13": "Spaced card number gives {IN_AADHAAR}{IN_VID}",
    "C13b": "Optional check-digit validator fixes labels",
    "C14": "Exact English output string",
    "C15": "{EMAIL}{IN_UPI_ID} double label",
    "C16": "Restricting the UPI pattern keeps labels distinct",
    "C17": "Regex masked UPI ID and IFSC",
    "C18": "Comprehend: BANK_ACCOUNT_NUMBER; UPI ID as EMAIL; IFSC as SWIFT_CODE low score",
    "C19": "Built-in bank account entities are US and IBAN only",
    "C20": "Built-in entities 3/3 in five languages",
    "C21": "Tamil and Bengali not documented; treat as starting point",
    "C22": "Comprehend hi gives ValidationException",
    "C23": "Comprehend en: four types in Hinglish, few in Hindi and Tamil",
    "C24": "Guardrails sensitive filters: 17 languages, Hindi the only Indian language",
    "C25": "Comprehend PII: English and Spanish",
    "C26": "Comprehend for English and Hinglish; guardrail for Indian scripts",
    "C27": "No crossRegionConfig; guardrail CRIS off",
    "C28": "APAC guardrail profile routes outside India",
    "C29": "Classic and Standard tier trade-off",
    "C30": "Devanagari Aadhaar not matched by the ASCII pattern",
    "C31": "Devanagari range with \\b doesn't match; without \\b partial masking",
    "C32": "Built-in PHONE masks Devanagari-digit phone",
    "C33": "Normalized Aadhaar in Hindi, Bengali, Tamil masked; normalized 13-digit not matched",
    "C34": "normalize_digits behavior",
    "C35": "Hinglish not identified as Hindi by DetectDominantLanguage",
    "C36": "Comprehend called in ap-south-1",
    "C37": "Converse with in. profile and guardrailConfig, trace disabled",
    "C38": "Read guardrail action from trace, not stopReason",
    "C39": "Drop the unmasked trace before returning",
    "C40": "System prompt evaluated only in guardContent",
    "C41": "Model ID in.anthropic.claude-haiku-4-5-20251001-v1:0",
    "C42": "source selects action set (INPUT blocks, OUTPUT masks)",
    "C43": "Converse guardrail doesn't evaluate toolResult",
    "C44": "Invocation log input holds the original request",
    "C45": "Logged output masked; trace on puts unmasked values in log",
    "C46": "Restrict logs:Unmask",
    "C47": "One-year retention reference (Rule 6(1)(e))",
    "C48": "Custom identifiers: up to 10, 200 characters, no parentheses",
    "C49": "Flat patterns mask invocation-log-shaped JSON",
    "C50": "Masking at ingestion; attach policy before logging",
    "C51": "Default view masked; logs:Unmask reveals",
    "C52": "Use in. not global.",
    "C53": "Use bedrock-runtime, not bedrock-mantle",
    "C54": "CloudTrail inferenceRegion in India; no user text",
    "C55": "Clean-up order and retained resources",
    "C56": "IAM on profile ARN plus model ARNs in both Regions",
    "C57": "bedrock:GuardrailIdentifier with versioned ARN",
    "C58": "Traces and assessments are sensitive",
    "C59": "Use only synthetic identifiers",
}


def _short(nodeid: str) -> str:
    return nodeid.replace("tests/", "")


def build(report: dict[str, Any], manual: dict[str, Any], experiment: dict[str, Any] | None) -> tuple[str, list[str]]:
    """Return the Markdown report and the list of claims without evidence."""
    by_claim: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for test in report.get("tests", []):
        metadata = test.get("metadata") or {}
        for claim in metadata.get("claims", []):
            by_claim[claim].append(test)

    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# Claim verification",
        "",
        f"Generated {generated} by `scripts/build_claim_report.py` from the pytest JSON report.",
        "Claim IDs follow the traceability matrix in the companion repository spec (Requirement 15).",
        "Values in observations are masked output or fixture tokens such as `<fixture:pan.upper>`.",
        "",
        "| Claim | Summary | Verified by | Result |",
        "|---|---|---|---|",
    ]
    missing: list[str] = []
    deviations: list[str] = []
    for claim, summary in CLAIMS.items():
        tests = by_claim.get(claim, [])
        entries: list[str] = []
        results: list[str] = []
        for test in tests:
            outcome = test.get("outcome", "unknown")
            entries.append(f"`{_short(test['nodeid'])}`")
            results.append(outcome)
            if outcome == "failed" and (test.get("metadata") or {}).get("observational"):
                observed = json.dumps((test.get("metadata") or {}).get("observed", {}), ensure_ascii=False)
                deviations.append(f"- {claim} `{_short(test['nodeid'])}`: observed `{observed}`")
        if claim == "C31" and experiment:
            entries.append("`experiments/devanagari_regex.py`")
            results.append(f"{'passed' if experiment.get('passed') else 'failed'} ({experiment.get('date')})")
            if not experiment.get("passed"):
                deviations.append(f"- C31 experiment: observed `{json.dumps(experiment.get('results'), ensure_ascii=False)}`")
        if claim in manual:
            entries.append(manual[claim]["verified_by"])
            results.append(manual[claim]["result"])
        if not entries:
            missing.append(claim)
            entries, results = ["(none)"], ["missing"]
        summary_text = summary.replace("|", "\\|")
        lines.append(f"| {claim} | {summary_text} | {'<br>'.join(entries)} | {', '.join(sorted(set(results)))} |")

    lines += ["", "## Deviations", ""]
    lines += deviations or ["None. Every observational test matched the behavior the post reports."]
    notes = manual.get("_notes", [])
    if notes:
        lines += ["", "## Notes for the author", ""] + [f"- {n}" for n in notes]
    return "\n".join(lines) + "\n", missing


def main(argv: list[str]) -> int:
    """Write the report and return 1 if any claim lacks evidence."""
    report_path = Path(argv[0]) if argv else ROOT / "reports" / "pytest.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    manual = yaml.safe_load(MANUAL.read_text(encoding="utf-8")) if MANUAL.exists() else {}
    experiment = json.loads(EXPERIMENT.read_text(encoding="utf-8")) if EXPERIMENT.exists() else None
    markdown, missing = build(report, manual or {}, experiment)
    OUTPUT.write_text(markdown, encoding="utf-8")
    print(f"Wrote {OUTPUT.relative_to(ROOT)}")
    if missing:
        print(f"Claims without a test or review entry: {', '.join(missing)}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
