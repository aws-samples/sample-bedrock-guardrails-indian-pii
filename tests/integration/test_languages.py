"""Indian languages (C20-C23, C35). Writes reports/language-coverage.md with counts only."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
from botocore.exceptions import ClientError

from tests.conftest import load_yaml

pytestmark = pytest.mark.integration

TEMPLATES = load_yaml("language_templates.yaml")
ENTITIES = ("NAME", "PHONE", "ADDRESS")
REPORT = Path(__file__).resolve().parents[2] / "reports" / "language-coverage.md"


def render(language: dict, person: str) -> str:
    """Render one template sentence for ``person``."""
    values = language["people"][person]
    return language["template"].format(**values)


def write_report(counts: dict[str, dict[str, int]], total: int) -> None:
    """Write per-language hit counts. No sentences or values are written."""
    REPORT.parent.mkdir(exist_ok=True)
    lines = [
        "# Built-in entity coverage by language",
        "",
        f"Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC by `tests/integration/test_languages.py`.",
        "Counts show how many of the synthetic template sentences had each entity masked.",
        "",
        "| Language | Documentation | " + " | ".join(ENTITIES) + " |",
        "|---|---|" + "---|" * len(ENTITIES),
    ]
    for key, language in TEMPLATES["languages"].items():
        cells = " | ".join(f"{counts[key][e]}/{total}" for e in ENTITIES)
        lines.append(f"| {language['label']} | {language['documentation']} | {cells} |")
    lines += [
        "",
        "\"Documented\" means the Amazon Bedrock Guardrails sensitive information filters page lists the language.",
        "\"Observed, not documented\" results are a starting point for your own tests, not documented support.",
    ]
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")


@pytest.mark.observational
@pytest.mark.claim("C20")
@pytest.mark.claim("C21")
def test_builtin_entities_by_language(guardrail, apply, observe) -> None:
    people = TEMPLATES["people"]
    counts: dict[str, dict[str, int]] = {}
    for key, language in TEMPLATES["languages"].items():
        counts[key] = {e: 0 for e in ENTITIES}
        for person in people:
            masked = apply(*guardrail, render(language, person)).text
            for entity in ENTITIES:
                counts[key][entity] += int(f"{{{entity}}}" in masked)
    write_report(counts, len(people))
    observe("counts", {k: dict(v) for k, v in counts.items()})
    assert TEMPLATES["languages"]["hindi"]["documentation"] == "documented"
    assert TEMPLATES["languages"]["tamil"]["documentation"] == "observed, not documented"
    assert TEMPLATES["languages"]["bengali"]["documentation"] == "observed, not documented"
    failures = {k: v for k, v in counts.items() if any(n != len(people) for n in v.values())}
    assert not failures, f"Expected {len(people)}/{len(people)} for every entity; got {failures}"


@pytest.mark.claim("C22")
@pytest.mark.claim("C25")
def test_comprehend_rejects_hindi(comprehend, observe) -> None:
    with pytest.raises(ClientError) as excinfo:
        comprehend.detect_pii_entities(Text=TEMPLATES["comprehend_samples"]["hindi"], LanguageCode="hi")
    error = excinfo.value.response["Error"]
    observe("error", f"{error['Code']}: {error['Message']}")
    assert error["Code"] == "ValidationException"
    assert "[en, es]" in error["Message"]


@pytest.mark.observational
@pytest.mark.claim("C23")
@pytest.mark.claim("C26")
def test_comprehend_english_code_on_indian_samples(comprehend, observe) -> None:
    found: dict[str, list[str]] = {}
    for key in ("hinglish", "hindi", "tamil"):
        entities = comprehend.detect_pii_entities(Text=TEMPLATES["comprehend_samples"][key], LanguageCode="en")["Entities"]
        found[key] = sorted({e["Type"] for e in entities if e["Score"] >= 0.8})
    observe("types_at_0.8", found)
    assert {"ADDRESS", "AGE", "NAME", "PHONE"} <= set(found["hinglish"])
    assert len(found["hindi"]) < len(found["hinglish"])
    assert len(found["tamil"]) < len(found["hinglish"])


@pytest.mark.observational
@pytest.mark.claim("C35")
def test_dominant_language_for_hinglish(comprehend, observe) -> None:
    languages = comprehend.detect_dominant_language(Text=TEMPLATES["comprehend_samples"]["hinglish"])["Languages"]
    top = max(languages, key=lambda item: item["Score"])
    observe("languages", [(item["LanguageCode"], round(item["Score"], 2)) for item in languages])
    assert top["LanguageCode"] != "hi"
