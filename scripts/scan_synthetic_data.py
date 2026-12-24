#!/usr/bin/env python3
"""Fail if a file contains a 12-digit Aadhaar-like number that passes the Verhoeff check.

Test data in this repository must be synthetic. Every 12-digit candidate (with optional
single space or hyphen separators, in any script's digits) must fail the checksum, so
a real Aadhaar number can't slip in by accident.

Usage:
    python scripts/scan_synthetic_data.py [FILE ...]   # default: all git-tracked files
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pii_filter.checkdigit import verhoeff_valid  # noqa: E402
from pii_filter.normalize import normalize_digits  # noqa: E402

CANDIDATE = re.compile(r"(?<![0-9])[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}(?![0-9])")
SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".drawio", ".ico"}


def tracked_files() -> list[Path]:
    """Return git-tracked files, or every file under the repository if git isn't available."""
    try:
        # Fixed command with no shell and no external input.
        out = subprocess.run(  # nosec B603 B607 # nosemgrep
            ["git", "ls-files"], cwd=ROOT, shell=False, check=True, capture_output=True, text=True
        ).stdout
        return [ROOT / line for line in out.splitlines() if line]
    except (subprocess.CalledProcessError, FileNotFoundError):
        excluded = {".venv", ".git", "cdk.out", "reports", "node_modules", ".hypothesis", ".pytest_cache"}
        return [p for p in ROOT.rglob("*") if p.is_file() and not excluded & set(p.relative_to(ROOT).parts)]


def scan_text(text: str) -> list[int]:
    """Return 1-based line numbers that hold a checksum-valid Aadhaar-like number."""
    hits: list[int] = []
    for number, line in enumerate(normalize_digits(text).splitlines(), start=1):
        if any(verhoeff_valid(re.sub(r"[ -]", "", m.group(0))) for m in CANDIDATE.finditer(line)):
            hits.append(number)
    return hits


def main(argv: list[str]) -> int:
    """Scan files and return a non-zero exit code if any checksum-valid number is found."""
    files = [Path(a) for a in argv] if argv else tracked_files()
    failures = 0
    for path in files:
        if path.suffix.lower() in SKIP_SUFFIXES or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for line in scan_text(text):
            # Print the location only, never the number.
            print(f"{path}:{line}: checksum-valid Aadhaar-like number; use a synthetic value that fails Verhoeff")
            failures += 1
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
