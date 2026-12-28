"""Tool-result masking tests with botocore Stubber (R9.1-R9.5, C42)."""

from __future__ import annotations

import logging

import pytest
from botocore.stub import ANY, Stubber

from pii_filter import tool_guard
from tests.conftest import FIXTURES

PAN = FIXTURES["pan"]["upper"]
AADHAAR = FIXTURES["aadhaar"]["spaced"]


@pytest.fixture
def stub(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(tool_guard, "GUARDRAIL_ID", "gr-test")
    monkeypatch.setattr(tool_guard, "GUARDRAIL_VERSION", "1")
    with Stubber(tool_guard.runtime) as stubber:
        yield stubber
        stubber.assert_no_pending_responses()


def _params(text: str) -> dict:
    return {
        "guardrailIdentifier": "gr-test",
        "guardrailVersion": "1",
        "source": "OUTPUT",
        "content": [{"text": {"text": text}}],
    }


def _resp(action: str, outputs: list[str], assessments: list | None = None) -> dict:
    return {
        "usage": {"topicPolicyUnits": 0, "contentPolicyUnits": 0, "wordPolicyUnits": 0,
                  "sensitiveInformationPolicyUnits": 1, "sensitiveInformationPolicyFreeUnits": 0,
                  "contextualGroundingPolicyUnits": 0},
        "action": action,
        "outputs": [{"text": t} for t in outputs],
        "assessments": assessments or [],
    }


def test_intervened_returns_masked(stub) -> None:
    stub.add_response("apply_guardrail", _resp("GUARDRAIL_INTERVENED", ["PAN {IN_PAN}"]), _params(f"PAN {PAN}"))
    assert tool_guard.mask_tool_result(f"PAN {PAN}") == "PAN {IN_PAN}"


def test_not_intervened_returns_original(stub) -> None:
    text = "रवि का ऑर्डर ५ है"
    stub.add_response("apply_guardrail", _resp("NONE", []), _params("रवि का ऑर्डर 5 है"))
    # The post's function returns the original, unnormalized text when nothing is masked.
    assert tool_guard.mask_tool_result(text) == text


def test_blocked_returns_blocked_message(stub) -> None:
    stub.add_response("apply_guardrail", _resp("GUARDRAIL_INTERVENED", ["This response can't be shown."]), _params(PAN))
    assert tool_guard.mask_tool_result(PAN) == "This response can't be shown."


def test_normalizes_before_apply(stub) -> None:
    stub.add_response(
        "apply_guardrail",
        _resp("GUARDRAIL_INTERVENED", ["Aadhaar {IN_AADHAAR}"]),
        _params(f"Aadhaar {AADHAAR}"),
    )
    assert tool_guard.mask_tool_result(f"Aadhaar {FIXTURES['indian_digits']['devanagari_aadhaar']}") == "Aadhaar {IN_AADHAAR}"


def test_split_chunks_rebuilds_text() -> None:
    text = "word " * 50 + "\n" + "x" * 30
    chunks = tool_guard.split_chunks(text, 40)
    assert "".join(c + s for c, s in chunks) == text
    assert all(len(c) <= 40 for c, _ in chunks)


def test_chunking_keeps_aadhaar_whole() -> None:
    prefix = "a" * 28
    text = f"{prefix} {AADHAAR} tail"
    # A naive split at 40 characters would land on a space inside the Aadhaar number.
    chunks = tool_guard.split_chunks(text, 40)
    assert any(AADHAAR in c for c, _ in chunks)
    assert "".join(c + s for c, s in chunks) == text


def test_long_input_is_chunked(stub, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tool_guard, "TOOL_CHUNK_CHARS", 40)
    text = f"Record one PAN {PAN} ok.\nRecord two Aadhaar {AADHAAR} ok."
    first, second = text.split("\n")
    stub.add_response("apply_guardrail", _resp("GUARDRAIL_INTERVENED", ["Record one PAN {IN_PAN} ok."]), _params(first))
    stub.add_response("apply_guardrail", _resp("GUARDRAIL_INTERVENED", ["Record two Aadhaar {IN_AADHAAR} ok."]), _params(second))
    assert tool_guard.mask_tool_result(text) == "Record one PAN {IN_PAN} ok.\nRecord two Aadhaar {IN_AADHAAR} ok."


def test_with_assessments_variant(stub) -> None:
    assessments = [{"sensitiveInformationPolicy": {"piiEntities": [], "regexes": [{"name": "IN_PAN", "match": PAN, "regex": "x", "action": "ANONYMIZED"}]}}]
    stub.add_response("apply_guardrail", _resp("GUARDRAIL_INTERVENED", ["{IN_PAN}"], assessments), _params(PAN))
    masked, found = tool_guard.mask_tool_result_with_assessments(PAN)
    assert masked == "{IN_PAN}"
    assert found == assessments


@pytest.mark.claim("C58")
def test_assessments_never_logged(stub, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    assessments = [{"sensitiveInformationPolicy": {"piiEntities": [], "regexes": [{"name": "IN_PAN", "match": PAN, "regex": "x", "action": "ANONYMIZED"}]}}]
    stub.add_response("apply_guardrail", _resp("GUARDRAIL_INTERVENED", ["{IN_PAN}"], assessments), _params(PAN))
    tool_guard.mask_tool_result(PAN)
    assert PAN not in caplog.text


def test_source_is_output(stub) -> None:
    stub.add_response(
        "apply_guardrail",
        _resp("NONE", []),
        {"guardrailIdentifier": ANY, "guardrailVersion": ANY, "source": "OUTPUT", "content": ANY},
    )
    tool_guard.mask_tool_result("hello")


# F02: chunk boundaries never split an identifier.

HYPHENATED = FIXTURES["aadhaar"]["hyphenated"]


def _chunks_keep(text: str, value: str, limit: int) -> None:
    chunks = tool_guard.split_chunks(text, limit)
    assert "".join(c + s for c, s in chunks) == text
    assert sum(c.count(value) for c, _ in chunks) == text.count(value)


@pytest.mark.parametrize("offset", range(0, 14))
def test_hyphenated_aadhaar_without_whitespace_stays_whole(offset: int) -> None:
    text = '{"k":"' + "x" * offset + '","id":"' + HYPHENATED + '","t":"' + "y" * 30 + '"}'
    for limit in range(10, 40):
        _chunks_keep(text, HYPHENATED, limit)


@pytest.mark.parametrize("limit", range(6, 30))
def test_spaced_aadhaar_where_every_space_is_between_digits(limit: int) -> None:
    text = f"{AADHAAR} {AADHAAR}"
    chunks = tool_guard.split_chunks(text, limit)
    assert "".join(c + s for c, s in chunks) == text
    for chunk, _ in chunks:
        # Every chunk holds whole digit groups only: no group of fewer than 4 digits.
        assert all(len(group) == 4 for group in chunk.split())


def test_long_run_without_safe_cut_grows_chunk() -> None:
    run = "a" * 50
    chunks = tool_guard.split_chunks(f"{run} end", 20)
    assert chunks[0][0] == run


def test_upi_and_pan_in_minified_json_stay_whole() -> None:
    upi, pan = FIXTURES["refund_sample"]["upi"], FIXTURES["pan"]["upper"]
    text = ('{"upi":"' + upi + '","pan":"' + pan + '"}') * 20
    for limit in range(15, 60):
        chunks = tool_guard.split_chunks(text, limit)
        assert sum(c.count(upi) for c, _ in chunks) == 20
        assert sum(c.count(pan) for c, _ in chunks) == 20


def test_empty_tool_result_skips_guardrail(stub) -> None:
    assert tool_guard.mask_tool_result("") == ""
    assert tool_guard.mask_tool_result_with_assessments("") == ("", [])


def test_blocked_chunk_returns_only_blocked_message(stub, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tool_guard, "TOOL_CHUNK_CHARS", 40)
    text = f"Record one PAN {PAN} ok.\nRecord two Aadhaar {AADHAAR} ok."
    first, _ = text.split("\n")
    blocked = [{"sensitiveInformationPolicy": {"piiEntities": [], "regexes": [
        {"name": "IN_PAN", "match": PAN, "regex": "x", "action": "BLOCKED"}]}}]
    stub.add_response("apply_guardrail", _resp("GUARDRAIL_INTERVENED", ["This response can't be shown."], blocked),
                      _params(first))
    assert tool_guard.mask_tool_result(text) == "This response can't be shown."


def test_model_output_with_ascii_digits_skips_guardrail(stub) -> None:
    # No stubbed response: an ApplyGuardrail call here would fail the test.
    text = "Your PAN is {IN_PAN} and order 12345 ships today."
    assert tool_guard.mask_model_output(text) == text
    assert tool_guard.mask_model_output("") == ""


@pytest.mark.claim("C33")
def test_model_output_with_indian_digits_is_normalized_and_masked(stub) -> None:
    devanagari = FIXTURES["indian_digits"]["devanagari_aadhaar"]
    stub.add_response(
        "apply_guardrail",
        _resp("GUARDRAIL_INTERVENED", ["आधार {IN_AADHAAR}"]),
        _params(f"आधार {AADHAAR}"),
    )
    assert tool_guard.mask_model_output(f"आधार {devanagari}") == "आधार {IN_AADHAAR}"


def test_model_output_not_intervened_returns_original(stub) -> None:
    text = "ऑर्डर ५ तैयार है"
    stub.add_response("apply_guardrail", _resp("NONE", []), _params("ऑर्डर 5 तैयार है"))
    assert tool_guard.mask_model_output(text) == text


def test_configure_sets_guardrail_and_chunk_size(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("GUARDRAIL_ID", "GUARDRAIL_VERSION", "TOOL_CHUNK_CHARS"):
        monkeypatch.setattr(tool_guard, name, getattr(tool_guard, name))
    tool_guard.configure("gr-x", "3", 123)
    assert (tool_guard.GUARDRAIL_ID, tool_guard.GUARDRAIL_VERSION, tool_guard.TOOL_CHUNK_CHARS) == ("gr-x", "3", 123)
