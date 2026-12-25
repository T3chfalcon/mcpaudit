"""Secret redaction (ARCHITECTURE.md section 8, THREAT_MODEL T-06).

Three layers:
  1. Rules hand raw secrets to the engine in RawEvidence.secrets / matched_secret.
  2. The Redactor masks every known secret of the scan in every evidence string,
     then sweeps for well-known token formats.
  3. Reporters and the API run `sweep()` again before output.

Masks keep at most a public, well-known prefix (e.g. "ghp_") plus the length,
never any secret characters.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable, Mapping

from mcpaudit.core.artifacts import (
    ArtifactSet,
    Document,
    ServerDefinition,
    ValueKind,
    classify_value,
)
from mcpaudit.core.textsafe import escape_untrusted

MIN_SECRET_LENGTH = 4

# Public prefixes that may be shown in masks (longest first when matching).
KNOWN_PREFIXES: tuple[str, ...] = tuple(
    sorted(
        [
            "github_pat_",
            "ghp_",
            "gho_",
            "ghu_",
            "ghs_",
            "ghr_",
            "glpat-",
            "xoxb-",
            "xoxp-",
            "xoxa-",
            "xoxr-",
            "xoxs-",
            "sk-ant-",
            "sk-proj-",
            "sk-",
            "sk_live_",
            "sk_test_",
            "rk_live_",
            "rk_test_",
            "AKIA",
            "ASIA",
            "AIza",
            "npm_",
            "pypi-",
            "hf_",
            "SG.",
            "eyJ",
        ],
        key=len,
        reverse=True,
    )
)

SENSITIVE_KEY = re.compile(
    r"(?i)(secret|token|passw(?:or)?d|passwd|api[_-]?key|apikey|authorization|"
    r"(?:^|[_\-.])auth(?:$|[_\-.])|credential|private[_-]?key|access[_-]?key|"
    r"session[_-]?(?:id|key|token)|cookie|signature|bearer|connection[_-]?string|dsn)"
)

# Patterns for the sweep. Each is prefix-anchored with a single character class
# after it, which keeps matching linear (THREAT_MODEL T-04). Distinctive prefixes
# have no left word boundary: redaction must also catch a token glued to other
# text (e.g. "\x1b[31mghp_..."). Only the generic "sk-" keeps a boundary, so that
# ordinary words such as "risk-assessment-framework" are not masked.
_SWEEP_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p)
    for p in (
        r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}",
        r"github_pat_[A-Za-z0-9_]{22,255}",
        r"glpat-[A-Za-z0-9_\-]{20,255}",
        r"xox[abprs]-[A-Za-z0-9\-]{10,255}",
        r"sk-ant-[A-Za-z0-9_\-]{20,255}",
        r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,255}",
        r"[rs]k_(?:live|test)_[A-Za-z0-9]{16,255}",
        r"(?:AKIA|ASIA)[A-Z2-7]{16}(?![A-Z2-7])",
        r"AIza[0-9A-Za-z_\-]{35}",
        r"npm_[A-Za-z0-9]{36}",
        r"pypi-[A-Za-z0-9_\-]{50,255}",
        r"hf_[A-Za-z0-9]{30,255}",
        r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}",
        r"eyJ[A-Za-z0-9_\-]{8,4096}\.eyJ[A-Za-z0-9_\-]{8,8192}\.[A-Za-z0-9_\-]{8,4096}",
    )
)
_BEARER = re.compile(r"(?i)\b(bearer|basic)(\s{1,10})([A-Za-z0-9._~+/=\-]{8,4096})")
_URL_USERINFO = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]{1,20}://[^/\s:@]{0,256}:)([^@\s/]{1,256})@")
_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----")
_MASK = re.compile(r"\*\*\*\*\(\d+ chars\)")


def mask_secret(value: str) -> str:
    prefix = next((p for p in KNOWN_PREFIXES if value.startswith(p) and len(value) > len(p)), "")
    return f"{prefix}****({len(value)} chars)"


def _redact_pem(text: str) -> str:
    out: list[str] = []
    pos = 0
    while True:
        begin = _PEM_BEGIN.search(text, pos)
        if begin is None:
            out.append(text[pos:])
            return "".join(out)
        end = _PEM_END.search(text, begin.end())
        stop = end.end() if end else len(text)
        out.append(text[pos : begin.start()])
        out.append(f"[PRIVATE KEY REDACTED]({stop - begin.start()} chars)")
        pos = stop


def _looks_tokenish(value: str) -> bool:
    """Distinguish 'Bearer abc123...' from prose such as 'basic authentication'."""
    if any(c.isdigit() or c in "._~+/=-" for c in value):
        return True
    return (
        len(value) >= 12 and any(c.isupper() for c in value[1:]) and any(c.islower() for c in value)
    )


def sweep(text: str) -> str:
    """Mask well-known secret formats in arbitrary text. Idempotent."""
    text = _redact_pem(text)
    for pattern in _SWEEP_PATTERNS:
        text = pattern.sub(lambda m: mask_secret(m.group(0)), text)

    def _bearer(m: re.Match[str]) -> str:
        token = m.group(3)
        if not _looks_tokenish(token) or _MASK.search(token):
            return m.group(0)
        return f"{m.group(1)}{m.group(2)}{mask_secret(token)}"

    def _userinfo(m: re.Match[str]) -> str:
        pw = m.group(2)
        if classify_value(pw) is ValueKind.REFERENCE or _MASK.fullmatch(pw):
            return m.group(0)
        return f"{m.group(1)}{mask_secret(pw)}@"

    text = _BEARER.sub(_bearer, text)
    return _URL_USERINFO.sub(_userinfo, text)


class Redactor:
    """Masks a fixed set of known secret values, then sweeps known formats."""

    def __init__(self, secrets: Iterable[str]) -> None:
        unique = {s for s in secrets if len(s) >= MIN_SECRET_LENGTH}
        ordered = sorted(unique, key=lambda s: (-len(s), s))
        self._masks = {s: mask_secret(s) for s in ordered}
        self._pattern = re.compile("|".join(re.escape(s) for s in ordered)) if ordered else None

    @property
    def secret_count(self) -> int:
        return len(self._masks)

    def redact(self, text: str) -> str:
        if self._pattern is not None:
            text = self._pattern.sub(lambda m: self._masks[m.group(0)], text)
        return sweep(text)

    def redact_optional(self, text: str | None) -> str | None:
        return None if text is None else self.redact(text)


def is_sensitive_key(name: str) -> bool:
    return SENSITIVE_KEY.search(name) is not None


def collect_sensitive_literals(artifacts: ArtifactSet) -> set[str]:
    """Defence in depth: literal values stored under sensitive names are masked
    everywhere, whether or not a secret rule flagged them."""
    found: set[str] = set()

    def add(value: str) -> None:
        value = value.strip()
        if classify_value(value) is ValueKind.LITERAL and len(value) >= MIN_SECRET_LENGTH:
            found.add(value)
            m = _BEARER.match(value)
            if m:
                found.add(m.group(3))

    for artifact in artifacts.artifacts:
        if isinstance(artifact, ServerDefinition):
            for name, cv in artifact.env:
                if is_sensitive_key(name):
                    add(cv.value)
            for name, cv in artifact.headers:
                if is_sensitive_key(name) or name.lower() in ("authorization", "cookie"):
                    add(cv.value)
            if artifact.url is not None:
                m = _URL_USERINFO.search(artifact.url.value)
                if m:
                    add(m.group(2))
        elif isinstance(artifact, Document):
            for _ptr, key, value in artifact.iter_strings():
                if key is not None and is_sensitive_key(key):
                    add(value)
    return found


def _clean_log_value(value: object) -> object:
    if value is None or isinstance(value, bool | int | float):
        return value  # keeps %d / %f formatting working
    return escape_untrusted(sweep(str(value)), keep_newlines=False)


class RedactingFilter(logging.Filter):
    """Logging filter (NFR-SEC-03): masks known secret formats and escapes control
    characters (so CR/LF in a request path cannot forge log lines). Installed on the
    API server's log handlers; MCPAudit itself never logs evidence.

    The message and each argument are cleaned in place, keeping the record's shape:
    formatters such as uvicorn's access formatter unpack ``record.args`` themselves.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = _clean_log_value(record.msg)
        args = record.args
        if isinstance(args, tuple):
            record.args = tuple(_clean_log_value(a) for a in args)
        elif isinstance(args, Mapping):
            record.args = {k: _clean_log_value(v) for k, v in args.items()}
        if record.exc_info and not record.exc_text:
            text = logging.Formatter().formatException(record.exc_info)
            record.exc_text = escape_untrusted(sweep(text), keep_newlines=True)
        return True
