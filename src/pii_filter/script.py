"""Script heuristic that routes text to the Amazon Comprehend layer.

Amazon Comprehend PII detection supports English and Spanish. Hinglish (Hindi in Latin
script) worked with the ``en`` language code in testing, while Devanagari, Tamil, and
Bengali text didn't. This module decides by script, not by language detection:
``DetectDominantLanguage`` doesn't identify Hinglish as Hindi, and its scores vary by sample
(``en`` 0.48 / ``id`` 0.32 in the author's test, ``id`` 0.43 / ``en`` 0.3 on the repository's
sample), so it can't route Hinglish reliably.
"""

DEFAULT_THRESHOLD = 0.8


def is_latin_script(text: str, threshold: float = DEFAULT_THRESHOLD) -> bool:
    """Return True if at least ``threshold`` of the alphabetic characters are ASCII.

    Text with no alphabetic characters counts as Latin script.
    """
    alphabetic = 0
    ascii_letters = 0
    for char in text:
        if char.isalpha():
            alphabetic += 1
            if char.isascii():
                ascii_letters += 1
    if alphabetic == 0:
        return True
    return ascii_letters / alphabetic >= threshold
