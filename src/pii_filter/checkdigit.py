"""Optional check-digit validator that corrects misleading placeholder labels.

A regex can't tell two same-length numbers apart. A 12-digit bank account number
matches the Aadhaar pattern, and a spaced 16-digit card number matches both the Aadhaar
and VID patterns. The value is masked either way, but the label is wrong. This module
relabels placeholders after the guardrail call, using the original matched values from
the ApplyGuardrail or Converse trace assessments. The values stay in memory only.

The Aadhaar checksum is configurable. Confirm the algorithm against UIDAI documentation
before relying on it.
"""

from __future__ import annotations

import re
from collections import defaultdict, deque
from collections.abc import Callable, Sequence

from pii_filter.safe_logging import log_event

# Verhoeff dihedral group tables.
_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)

PLACEHOLDER_RE = re.compile(r"\{([A-Z][A-Z0-9_]*)\}")
AADHAAR = "IN_AADHAAR"
VID = "IN_VID"


def digits_only(value: str) -> str:
    """Return the ASCII digits in ``value``."""
    return "".join(c for c in value if c.isascii() and c.isdigit())


def verhoeff_valid(digits: str) -> bool:
    """Return True if ``digits`` passes the Verhoeff check."""
    clean = digits_only(digits)
    if not clean or len(clean) != len(digits.replace(" ", "").replace("-", "")):
        return False
    check = 0
    for i, char in enumerate(reversed(clean)):
        check = _D[check][_P[i % 8][int(char)]]
    return check == 0


def verhoeff_check_digit(digits: str) -> str:
    """Return the Verhoeff check digit to append to ``digits``."""
    check = 0
    for i, char in enumerate(reversed(digits_only(digits))):
        check = _D[check][_P[(i + 1) % 8][int(char)]]
    return str(_INV[check])


def luhn_valid(digits: str) -> bool:
    """Return True if ``digits`` passes the Luhn check."""
    clean = digits_only(digits)
    if len(clean) < 2 or len(clean) != len(digits.replace(" ", "").replace("-", "")):
        return False
    total = 0
    for i, char in enumerate(reversed(clean)):
        value = int(char)
        if i % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


CHECKSUMS: dict[str, Callable[[str], bool]] = {"verhoeff": verhoeff_valid, "luhn": luhn_valid}


def get_checksum(name: str) -> Callable[[str], bool]:
    """Return the checksum function registered as ``name``."""
    try:
        return CHECKSUMS[name.lower()]
    except KeyError as exc:
        raise ValueError(f"Unknown checksum {name!r}; choose from {sorted(CHECKSUMS)}") from exc


def regex_matches_from_assessments(assessments: Sequence[dict]) -> list[tuple[str, str]]:
    """Extract ordered ``(name, match)`` pairs from guardrail assessments.

    Accepts the ``assessments`` list from ApplyGuardrail, or a list of assessment
    objects collected from a Converse trace. Keep the result in memory only.
    """
    pairs: list[tuple[str, str]] = []
    for assessment in assessments:
        policy = assessment.get("sensitiveInformationPolicy") or {}
        for item in policy.get("regexes", []):
            if "name" in item and "match" in item:
                pairs.append((item["name"], item["match"]))
    return pairs


def relabel_placeholders(
    masked_text: str,
    regex_matches: Sequence[tuple[str, str]],
    checksum: str | Callable[[str], bool] = "verhoeff",
) -> str:
    """Relabel numeric placeholders using check digits.

    Rules:
    - ``{IN_AADHAAR}`` whose 12-digit match fails the Aadhaar checksum becomes ``{NUMBER}``.
    - An adjacent ``{IN_AADHAAR}{IN_VID}`` pair from one 16-digit span becomes
      ``{CARD_NUMBER}`` if the span passes Luhn, otherwise ``{IN_VID}``.

    If the placeholder counts don't line up with ``regex_matches``, the text is returned
    unchanged. The function never guesses, and it never returns or logs a matched value.
    """
    aadhaar_ok = get_checksum(checksum) if isinstance(checksum, str) else checksum
    queues: dict[str, deque[str]] = defaultdict(deque)
    for name, match in regex_matches:
        queues[name].append(match)

    regex_names = set(queues)
    found = [m for m in PLACEHOLDER_RE.finditer(masked_text) if m.group(1) in {AADHAAR, VID}]
    counts: dict[str, int] = defaultdict(int)
    for m in PLACEHOLDER_RE.finditer(masked_text):
        if m.group(1) in regex_names or m.group(1) in {AADHAAR, VID}:
            counts[m.group(1)] += 1
    if any(counts[name] != len(queues[name]) for name in set(counts) | regex_names):
        log_event("checkdigit_mismatch", count=len(found))
        return masked_text

    pieces: list[str] = []
    cursor = 0
    index = 0
    while index < len(found):
        current = found[index]
        pieces.append(masked_text[cursor : current.start()])
        nxt = found[index + 1] if index + 1 < len(found) else None
        if (
            current.group(1) == AADHAAR
            and nxt is not None
            and nxt.group(1) == VID
            and nxt.start() == current.end()
        ):
            aadhaar_match = digits_only(queues[AADHAAR].popleft())
            vid_match = digits_only(queues[VID].popleft())
            if len(vid_match) == 16 and vid_match.startswith(aadhaar_match):
                pieces.append("{CARD_NUMBER}" if luhn_valid(vid_match) else "{IN_VID}")
            else:
                pieces.append(current.group(0) + nxt.group(0))
            cursor = nxt.end()
            index += 2
            continue
        match_digits = digits_only(queues[current.group(1)].popleft())
        if current.group(1) == AADHAAR and len(match_digits) == 12 and not aadhaar_ok(match_digits):
            pieces.append("{NUMBER}")
        else:
            pieces.append(current.group(0))
        cursor = current.end()
        index += 1
    pieces.append(masked_text[cursor:])
    return "".join(pieces)
