"""Make untrusted text safe to display (THREAT_MODEL T-07).

Escapes C0/C1 control characters (including ESC, so no ANSI/OSC sequences
reach a terminal), bidirectional overrides, zero-width characters and
Unicode tag characters. Escaped characters are shown as \\u{XXXX} so a
reviewer can see that they were there.
"""

from __future__ import annotations

import unicodedata

_INVISIBLE = frozenset(
    [
        *(0x00AD, 0x061C, 0x115F, 0x1160, 0x180E, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F),
        *range(0x202A, 0x202F),  # bidi embeddings/overrides
        *range(0x2060, 0x2065),  # word joiner, invisible operators
        *range(0x2066, 0x206A),  # bidi isolates
        *(0x3164, 0xFEFF, 0xFFA0),
    ]
)


def is_unsafe_char(ch: str, *, keep_newlines: bool = True) -> bool:
    cp = ord(ch)
    if ch in "\n\t":
        return not keep_newlines
    if cp < 0x20 or 0x7F <= cp <= 0x9F:
        return True
    if cp in _INVISIBLE or 0xE0000 <= cp <= 0xE007F:  # tag characters
        return True
    if 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF:  # variation selectors
        return True
    category = unicodedata.category(ch)
    return category in ("Cs", "Co", "Cn") and cp > 0x7F  # surrogates, private use, unassigned


def escape_untrusted(text: str, *, keep_newlines: bool = True) -> str:
    out: list[str] = []
    for ch in text:
        if is_unsafe_char(ch, keep_newlines=keep_newlines):
            out.append(f"\\u{{{ord(ch):04X}}}")
        else:
            out.append(ch)
    return "".join(out)


def truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 1)] + "…"


def safe_snippet(text: str, limit: int) -> str:
    """Escape, collapse to a single line and cap length."""
    escaped = escape_untrusted(text, keep_newlines=False)
    return truncate(escaped, limit)
