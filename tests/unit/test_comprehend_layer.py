"""Amazon Comprehend layer tests with botocore Stubber (R8.3-R8.5, C26, C36)."""

from __future__ import annotations

import pytest
from botocore.stub import Stubber

from pii_filter.comprehend_layer import make_client, redact_with_comprehend
from tests.conftest import FIXTURES, load_yaml

SAMPLES = load_yaml("language_templates.yaml")["comprehend_samples"]
TEXT = "Call Ravi Kumar Sharma on +91 98765 43210."


@pytest.fixture
def client():
    return make_client()


@pytest.mark.claim("C36")
def test_client_region_is_mumbai(client) -> None:
    assert client.meta.region_name == "ap-south-1"


@pytest.mark.claim("C26")
def test_non_latin_skips_comprehend(client) -> None:
    with Stubber(client) as stub:
        assert redact_with_comprehend(client, SAMPLES["hindi"]) == (SAMPLES["hindi"], [])
        stub.assert_no_pending_responses()


def test_low_contains_score_skips_detect(client) -> None:
    with Stubber(client) as stub:
        stub.add_response(
            "contains_pii_entities",
            {"Labels": [{"Name": "NAME", "Score": 0.5}]},
            {"Text": TEXT, "LanguageCode": "en"},
        )
        assert redact_with_comprehend(client, TEXT, min_score=0.8) == (TEXT, [])
        stub.assert_no_pending_responses()


@pytest.mark.claim("C26")
def test_redaction_by_offsets(client) -> None:
    name_start = TEXT.index("Ravi")
    phone_start = TEXT.index("+91")
    with Stubber(client) as stub:
        stub.add_response(
            "contains_pii_entities",
            {"Labels": [{"Name": "NAME", "Score": 0.99}, {"Name": "PHONE", "Score": 0.99}]},
            {"Text": TEXT, "LanguageCode": "en"},
        )
        stub.add_response(
            "detect_pii_entities",
            {
                "Entities": [
                    {"Type": "NAME", "Score": 0.99, "BeginOffset": name_start, "EndOffset": name_start + 17},
                    {"Type": "PHONE", "Score": 0.99, "BeginOffset": phone_start, "EndOffset": phone_start + 15},
                    {"Type": "ADDRESS", "Score": 0.3, "BeginOffset": 0, "EndOffset": 4},
                ]
            },
            {"Text": TEXT, "LanguageCode": "en"},
        )
        redacted, types = redact_with_comprehend(client, TEXT)
    assert redacted == "Call [NAME] on [PHONE]."
    assert types == ["NAME", "PHONE"]


def test_text_size_error_falls_back(client) -> None:
    with Stubber(client) as stub:
        stub.add_client_error("contains_pii_entities", service_error_code="TextSizeLimitExceededException")
        assert redact_with_comprehend(client, TEXT) == (TEXT, [])


def test_oversized_input_skips_without_calling(client) -> None:
    big = "a " * 60_000
    with Stubber(client) as stub:
        assert redact_with_comprehend(client, big) == (big, [])
        stub.assert_no_pending_responses()


def test_other_errors_raise(client) -> None:
    from botocore.exceptions import ClientError

    with Stubber(client) as stub:
        stub.add_client_error("contains_pii_entities", service_error_code="AccessDeniedException")
        with pytest.raises(ClientError):
            redact_with_comprehend(client, FIXTURES["english_sample"]["input"])
