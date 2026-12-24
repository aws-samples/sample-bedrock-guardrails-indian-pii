"""Indian-script digit normalization.

Guardrails regex filters in this sample use ASCII digit classes such as ``[0-9]``.
An Aadhaar number written in Devanagari, Bengali, or Tamil digits doesn't match them,
so the AWS Lambda function converts digits to ASCII before it calls Amazon Comprehend
or the guardrail. The function below is identical to the snippet in the blog post.
"""

import unicodedata


def normalize_digits(text: str) -> str:
    """Convert decimal digits in any script (for example, Devanagari) to ASCII."""
    return "".join(
        str(unicodedata.decimal(c)) if not c.isascii() and unicodedata.decimal(c, None) is not None else c
        for c in text)
