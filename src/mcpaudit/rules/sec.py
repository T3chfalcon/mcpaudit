"""SEC: secret detection in every parsed document.

Values are matched with prefix-anchored, linear patterns, then validated
in context (placeholders, references, entropy). Matched secrets are passed
to the engine as `matched_secret` so they are masked everywhere.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass

from mcpaudit.core.artifacts import Artifact, Document, ServerDefinition, ValueKind, classify_value
from mcpaudit.core.enums import AffectedType, ArtifactKind, Confidence, Kind, Severity
from mcpaudit.core.models import SourceLocation
from mcpaudit.core.redaction import is_sensitive_key
from mcpaudit.core.registry import register
from mcpaudit.core.rule import RawEvidence, RawResult, Rule, RuleContext
from mcpaudit.rules._common import is_placeholder, server_result, shannon_entropy
from mcpaudit.rules._meta import meta, mod

DOC = (ArtifactKind.DOCUMENT,)
MAX_VALUE = 200_000


@dataclass(frozen=True)
class _Str:
    location: SourceLocation
    key: str | None
    value: str


def strings(doc: Document) -> Iterator[_Str]:
    """String values of structured docs, or lines of text docs."""
    if doc.format == "text":
        for n, line in enumerate(doc.text.splitlines(), start=1):
            yield _Str(SourceLocation(file=doc.path, line=n, column=1), None, line[:MAX_VALUE])
        return
    for ptr, key, value in doc.iter_strings():
        if key is None and not ptr:  # root scalar
            continue
        yield _Str(doc.location(ptr), key, value[:MAX_VALUE])


def _file_result(
    doc: Document,
    s: _Str,
    summary: str,
    secret: str,
    *,
    modifiers: Sequence[str] = (),
    discriminator: str = "",
    confidence: Confidence | None = None,
    context: dict[str, str] | None = None,
) -> RawResult:
    return RawResult(
        location=s.location,
        affected_type=AffectedType.FILE,
        affected_name=doc.path,
        evidence=RawEvidence(
            summary=summary,
            snippet=s.value,
            matched_secret=secret,
            context=tuple(sorted((context or {}).items())),
        ),
        modifiers=tuple(modifiers),
        discriminator=discriminator,
        confidence=confidence,
    )


# --- MCP-SEC-001 -------------------------------------------------------------------
_PEM = re.compile(
    r"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?)-----"
)
_B64_BODY = re.compile(r"[A-Za-z0-9+/=]{40,}")


@register
class PrivateKey(Rule):
    meta = meta(
        "MCP-SEC-001",
        "Private key material in file",
        kind=Kind.FINDING,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        applies_to=DOC,
        description="""A PEM-encoded private key (RSA, EC, OpenSSH, PGP, PKCS#8) is stored in a
            scanned file. Anyone who can read the file can impersonate the key's owner.""",
        detection_logic="""Match a `-----BEGIN ... PRIVATE KEY-----` header followed by at least
            40 characters of base64 body (header-only placeholders are ignored). Encrypted keys
            are reported at High.""",
        limitations="""Keys in binary formats (DER, PKCS#12), keys split across several values,
            or base64-wrapped PEM blobs are not detected.""",
        impact="Impersonation of the key owner; decryption of protected data.",
        remediation="""Remove the key, rotate it (treat it as compromised if the file was ever
            shared or committed), and load keys from a secret manager or a file outside the
            configuration.""",
        cwe_ids=(321, 798),
        modifiers=(mod("encrypted", "key is passphrase-encrypted", Severity.HIGH),),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, Document):
            return
        if artifact.format == "text":  # PEM spans lines: scan whole text once
            items: Iterable[_Str] = [_Str(SourceLocation(file=artifact.path), None, artifact.text)]
        else:
            items = strings(artifact)
        for s in items:
            m = _PEM.search(s.value)
            if not m:
                continue
            body = s.value[m.end() : m.end() + 4000].replace("\\n", "\n")
            if not _B64_BODY.search(body.replace("\n", "")):
                continue
            encrypted = "ENCRYPTED" in m.group(1) or "Proc-Type: 4,ENCRYPTED" in body
            yield _file_result(
                artifact,
                s,
                f"{m.group(1).title()} found",
                s.value[m.start() :],
                modifiers=["encrypted"] if encrypted else [],
                discriminator=str(s.location.pointer or s.location.line),
            )


# --- MCP-SEC-002 -------------------------------------------------------------------
_AWS_ID = re.compile(r"\b((?:AKIA|ASIA)[A-Z2-7]{16})\b")
_AWS_SECRET_KEY = re.compile(r"(?i)aws.{0,20}secret.{0,20}key|secret_access_key")
_AWS_SECRET = re.compile(r"^[A-Za-z0-9/+]{40}$")
_AZURE_KEY = re.compile(r"(?i)\bAccountKey=([A-Za-z0-9+/]{60,100}={0,2})")
_AZURE_SAS = re.compile(r"(?i)[?&;]sig=([A-Za-z0-9%+/=]{30,200})")
AWS_DOC_EXAMPLES = frozenset({"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"})


@register
class CloudCredential(Rule):
    meta = meta(
        "MCP-SEC-002",
        "Cloud provider credential in file",
        kind=Kind.FINDING,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        applies_to=DOC,
        description="""AWS access keys, Google Cloud service-account keys or Azure storage keys /
            SAS signatures are stored in a scanned file. Cloud credentials usually grant broad
            access to infrastructure and data.""",
        detection_logic="""AWS key IDs (AKIA/ASIA + 16 base32 chars) and 40-character secret
            keys under AWS secret key names; Google service-account JSON (`type:
            service_account` with a `private_key`); Azure `AccountKey=` and SAS `sig=` values.
            AWS documentation example keys are reported as Informational.""",
        limitations="""Other providers (Alibaba, Oracle, DigitalOcean, ...) are covered only
            by the generic SEC-005 rule. Key validity is not checked (no network calls).""",
        impact="Access to cloud infrastructure, data and billing under the owner's identity.",
        remediation="""Deactivate and rotate the credential, review its recent use in cloud
            audit logs, and switch to short-lived credentials or a secret manager referenced via
            environment variables.""",
        cwe_ids=(798,),
        modifiers=(
            mod("documentation-example", "published AWS documentation example key", Severity.INFO),
        ),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, Document):
            return
        root = artifact.root
        if (
            isinstance(root, dict)
            and root.get("type") == "service_account"
            and isinstance(root.get("private_key"), str)
            and "PRIVATE KEY" in root["private_key"]
        ):
            s = _Str(artifact.location("/private_key"), "private_key", root["private_key"])
            yield _file_result(
                artifact,
                s,
                "Google Cloud service-account key file",
                root["private_key"],
                discriminator="gcp-service-account",
            )
        for s in strings(artifact):
            for m in _AWS_ID.finditer(s.value):
                mods = ["documentation-example"] if m.group(1) in AWS_DOC_EXAMPLES else []
                yield _file_result(
                    artifact,
                    s,
                    "AWS access key ID",
                    m.group(1),
                    modifiers=mods,
                    discriminator=f"aws-id:{m.start()}",
                )
            if s.key and _AWS_SECRET_KEY.search(s.key) and _AWS_SECRET.match(s.value.strip()):
                mods = ["documentation-example"] if s.value.strip() in AWS_DOC_EXAMPLES else []
                yield _file_result(
                    artifact,
                    s,
                    "AWS secret access key",
                    s.value.strip(),
                    modifiers=mods,
                    discriminator="aws-secret",
                )
            azure = _AZURE_KEY.search(s.value)
            if azure:
                yield _file_result(
                    artifact,
                    s,
                    "Azure storage account key",
                    azure.group(1),
                    discriminator="azure-key",
                )
            sas = _AZURE_SAS.search(s.value)
            if sas and (
                "blob.core.windows.net" in s.value
                or "SharedAccessSignature" in s.value
                or "sv=" in s.value
            ):
                yield _file_result(
                    artifact,
                    s,
                    "Azure SAS token signature",
                    sas.group(1),
                    discriminator="azure-sas",
                )


# --- MCP-SEC-003 -------------------------------------------------------------------
@dataclass(frozen=True)
class TokenFormat:
    name: str
    pattern: re.Pattern[str]
    test_marker: str | None = None  # substring that marks a test-mode key


TOKEN_FORMATS: tuple[TokenFormat, ...] = tuple(
    TokenFormat(name, re.compile(p), test)
    for name, p, test in (
        ("GitHub token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b", None),
        ("GitHub fine-grained token", r"\bgithub_pat_[A-Za-z0-9_]{60,255}", None),
        ("GitLab token", r"\bglpat-[A-Za-z0-9_\-]{20,64}", None),
        ("Slack token", r"\bxox[abposr]-[A-Za-z0-9\-]{10,255}", None),
        (
            "Slack webhook URL",
            r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,20}/B[A-Z0-9]{6,20}/[A-Za-z0-9]{16,40}",
            None,
        ),
        ("Stripe secret key", r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,255}", "_test_"),
        ("Anthropic API key", r"\bsk-ant-[A-Za-z0-9_\-]{32,255}", None),
        ("OpenAI API key", r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,255}", None),
        ("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b", None),
        ("npm access token", r"\bnpm_[A-Za-z0-9]{36}\b", None),
        ("PyPI API token", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,255}", None),
        ("Hugging Face token", r"\bhf_[A-Za-z]{34}\b", None),
        ("SendGrid API key", r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b", None),
        ("Discord bot token", r"\b[MN][A-Za-z\d]{23,25}\.[\w-]{6}\.[\w-]{27,38}\b", None),
        ("Telegram bot token", r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b", None),
    )
)


def known_token(value: str) -> Iterator[tuple[TokenFormat, str]]:
    for fmt in TOKEN_FORMATS:
        for m in fmt.pattern.finditer(value):
            yield fmt, m.group(0)


@register
class KnownFormatToken(Rule):
    meta = meta(
        "MCP-SEC-003",
        "API token with a known format in file",
        kind=Kind.FINDING,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        applies_to=DOC,
        description="""A token matching a published credential format (GitHub, GitLab, Slack,
            Stripe, Anthropic, OpenAI, Google, npm, PyPI, Hugging Face, SendGrid, Discord,
            Telegram) is stored in plain text in a scanned file.""",
        detection_logic="""Prefix-anchored patterns with fixed charset and length per provider;
            matches that look like placeholders (repeated characters, `example`, `your-...`)
            are dropped. Test-mode keys (Stripe `sk_test_`) are reported at Low.""",
        limitations="""Formats change over time and only the listed providers are covered;
            other secrets fall to SEC-005. Tokens are not validated against the provider (no
            network calls), so revoked tokens are still reported.""",
        impact="Account or API access as the token owner; data exposure and abuse billing.",
        remediation="""Revoke and rotate the token, then reference it from the environment
            (`${VAR}`) or the client's secret input mechanism instead of storing it in the
            file.""",
        cwe_ids=(798, 312),
        modifiers=(mod("test-mode", "provider test-mode key with no live access", Severity.LOW),),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, Document):
            return
        for s in strings(artifact):
            for fmt, token in known_token(s.value):
                if is_placeholder(token) or shannon_entropy(token) < 3.0:
                    continue
                mods = ["test-mode"] if fmt.test_marker and fmt.test_marker in token else []
                yield _file_result(
                    artifact,
                    s,
                    f"{fmt.name} found",
                    token,
                    modifiers=mods,
                    discriminator=f"{fmt.name}:{token[:6]}:{len(token)}",
                )


# --- MCP-SEC-004 -------------------------------------------------------------------
_URL_CRED = re.compile(
    r"\b([a-z][a-z0-9+.\-]{1,20})://([^\s/:@]{1,256}):([^\s@/]{1,256})@([^\s/?#]{1,256})", re.I
)
_ADO_PWD = re.compile(r"(?i)(?:^|;)\s*(?:password|pwd)\s*=\s*([^;]{4,256})")


@register
class UrlCredentials(Rule):
    meta = meta(
        "MCP-SEC-004",
        "Credentials embedded in a URL or connection string",
        kind=Kind.FINDING,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        applies_to=DOC,
        description="""A URL or database connection string contains a literal password
            (scheme://user:password@host, or `Password=` in a key/value connection string).
            These strings are copied into logs, error messages and process listings.""",
        detection_logic="""Match `scheme://user:password@host` and `Password=`/`Pwd=` segments.
            Passwords that are references (${VAR}) or placeholders are ignored.""",
        limitations="""Credentials passed as separate fields (`password: ...`) are covered by
            SEC-005 instead. URL-encoded placeholder passwords may still be reported.""",
        impact="Database or service access with the embedded account.",
        remediation="""Rotate the password and build the connection string at runtime from an
            environment variable or secret manager.""",
        cwe_ids=(798, 256),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, Document):
            return
        for s in strings(artifact):
            for m in _URL_CRED.finditer(s.value):
                pw = m.group(3)
                if is_placeholder(pw) or pw.startswith("$"):
                    continue
                yield _file_result(
                    artifact,
                    s,
                    f"{m.group(1)} URL contains a password for user `{m.group(2)}` at {m.group(4)}",
                    pw,
                    discriminator=f"url:{m.group(1)}:{m.group(4)}",
                )
            if ";" in s.value or s.value.lower().startswith(("password=", "pwd=")):
                for m in _ADO_PWD.finditer(s.value):
                    pw = m.group(1).strip()
                    if not is_placeholder(pw):
                        yield _file_result(
                            artifact,
                            s,
                            "connection string contains a password",
                            pw,
                            discriminator="ado",
                        )


# --- MCP-SEC-005 -------------------------------------------------------------------
_NON_SECRET_SUFFIX = re.compile(
    r"(?i)(?:_|-|\.)?(?:url|uri|endpoint|file|path|dir|name|env|var|id|type|length|expir\w*|"
    r"header|prefix|count|enabled|required|mode|policy|format|algorithm|scope|scopes|ttl|"
    r"timeout|description|help|hint|label|placeholder|location|provider|source)$"
)
_WORDISH = re.compile(r"^[A-Za-z]+(?:[ _\-][A-Za-z]+)*$")
# Module paths and host names (``mcpaudit.core.enums``, ``api.example.com``): lowercase
# identifier segments joined by dots. JWTs and provider tokens have their own rules.
_DOTTED_IDENTIFIER = re.compile(r"^[a-z_][a-z0-9_\-]*(?:\.[a-z_][a-z0-9_\-]*)+$")


def _generic_candidate(key: str | None, value: str) -> bool:
    if key is None or not is_sensitive_key(key) or _NON_SECRET_SUFFIX.search(key):
        return False
    v = value.strip()
    if len(v) < 12 or len(v) > 4096 or v.count(" ") >= 2:
        return False
    if classify_value(v) is not ValueKind.LITERAL or is_placeholder(v):
        return False
    if v.lower().startswith(("bearer ", "basic ", "http://", "https://", "/", "./", "~")):
        return False  # headers: SEC-006; URLs: SEC-004/TRN-002; paths are not secrets
    if (
        _WORDISH.match(v)
        or _DOTTED_IDENTIFIER.match(v)
        or v.lower() in ("true", "false", "null", "none")
    ):
        return False
    return shannon_entropy(v) >= 3.0


@register
class GenericSecret(Rule):
    meta = meta(
        "MCP-SEC-005",
        "Literal secret stored under a sensitive name",
        kind=Kind.INDICATOR,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        applies_to=DOC,
        description="""A value stored under a name such as *_TOKEN, *_SECRET, *_PASSWORD or
            *_API_KEY is a literal, high-entropy string rather than a reference to an
            environment variable or secret input.""",
        detection_logic="""Key name matches the sensitive-name pattern (and does not end in a
            non-secret suffix such as _URL, _FILE, _NAME, _ID); value is a literal of 12+
            characters, not a placeholder, not prose, Shannon entropy >= 3.0, and not already a
            known format (SEC-003). Confidence is high for 24+ characters with entropy >= 4.0.""",
        limitations="""Short or low-entropy real passwords are missed by design to keep false
            positives low; secrets under innocuous names are not detected. Values made only of
            lowercase identifier segments joined by dots (module paths, host names) are not
            reported.""",
        impact="Exposure of whatever system the credential protects.",
        remediation="""Replace the literal with an environment reference (`${NAME}`) or the
            client's secret-input feature, and rotate the exposed value.""",
        cwe_ids=(798, 312),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, Document) or artifact.format == "text":
            return
        for s in strings(artifact):
            if "/headers/" in s.location.pointer or not _generic_candidate(s.key, s.value):
                continue
            v = s.value.strip()
            if (
                any(True for _ in known_token(v))
                or _URL_CRED.search(v)
                or _PEM.search(v)
                or _JWT.search(v)
            ):
                continue
            conf = Confidence.HIGH if len(v) >= 24 and shannon_entropy(v) >= 4.0 else None
            yield _file_result(
                artifact,
                s,
                f"literal value stored in sensitive field `{s.key}`",
                v,
                confidence=conf,
                discriminator=s.key or "",
            )


# --- MCP-SEC-006 -------------------------------------------------------------------
_AUTH_SCHEME = re.compile(r"(?i)^\s*(bearer|basic|token|apikey|api-key)\s+(\S{6,4096})\s*$")
_SECRET_HEADERS = re.compile(
    r"(?i)^(?:x-)?(?:api[-_]?key|auth[-_]?token|access[-_]?token|"
    r"private[-_]?token|cookie|x-auth|secret|token)$"
)


@register
class HeaderCredential(Rule):
    meta = meta(
        "MCP-SEC-006",
        "Literal credential in HTTP header configuration",
        kind=Kind.FINDING,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        applies_to=(ArtifactKind.SERVER,),
        description="""A remote MCP server's `headers` contain a literal credential (an
            Authorization Bearer/Basic value or an API-key header) instead of a reference to an
            environment variable or input prompt.""",
        detection_logic="""For each configured header: Authorization values with a literal
            (non-reference, non-placeholder) credential part, and API-key style header names
            with a literal value of 6+ characters.""",
        limitations="""Headers produced at runtime by helper commands (for example Claude
            Code `headersHelper`) are not evaluated.""",
        impact="Anyone who can read the configuration can call the remote server as this user.",
        remediation="""Use `${VAR}` or `${input:...}` references for header values, or the
            server's OAuth flow, and rotate the exposed credential.""",
        cwe_ids=(798, 522),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ServerDefinition):
            return
        for name, cv in artifact.headers:
            value = cv.value
            secret = None
            if name.lower() in ("authorization", "proxy-authorization"):
                m = _AUTH_SCHEME.match(value)
                cred = m.group(2) if m else value.strip()
                if cred and not is_placeholder(cred) and classify_value(cred) is ValueKind.LITERAL:
                    secret = cred
            elif (
                _SECRET_HEADERS.match(name)
                and len(value.strip()) >= 6
                and not is_placeholder(value)
                and classify_value(value) is ValueKind.LITERAL
            ):
                secret = value.strip()
            if secret:
                yield server_result(
                    artifact,
                    f"header `{name}` contains a literal credential",
                    location=cv.location,
                    matched_secret=secret,
                    discriminator=name.lower(),
                )


_JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,4096}\.eyJ[A-Za-z0-9_\-]{8,8192}\.[A-Za-z0-9_\-]{8,4096}")


def _b64json(part: str) -> dict[str, object] | None:
    try:
        raw = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
        value = json.loads(raw)
    except (ValueError, binascii.Error):
        return None
    return value if isinstance(value, dict) else None


@register
class JsonWebToken(Rule):
    meta = meta(
        "MCP-SEC-007",
        "JSON Web Token stored in file",
        kind=Kind.FINDING,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        applies_to=DOC,
        description="""A signed JSON Web Token is stored in a scanned file. JWTs are bearer
            credentials: whoever holds one can use it until it expires.""",
        detection_logic="""Three base64url segments starting with `eyJ`; the header must decode
            to a JSON object with an `alg` field. The token is decoded only to read `alg` and
            `exp`; the signature is never verified and nothing is sent anywhere.""",
        limitations="""Expired tokens are still reported (the expiry is shown as context
            because the scanner does not compare it with the clock). Encrypted JWE tokens (five
            segments) are not matched.""",
        impact="Session or API access as the token subject until expiry.",
        remediation="""Remove the token, revoke it if the issuer supports revocation, and
            obtain tokens at runtime instead of storing them.""",
        cwe_ids=(798, 522),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, Document):
            return
        for s in strings(artifact):
            for m in _JWT.finditer(s.value):
                token = m.group(0)
                header = _b64json(token.split(".", 1)[0])
                if header is None or "alg" not in header:
                    continue
                payload = _b64json(token.split(".")[1]) or {}
                context = {"alg": str(header.get("alg"))[:20]}
                if isinstance(payload.get("exp"), int):
                    context["exp"] = str(payload["exp"])
                yield _file_result(
                    artifact,
                    s,
                    "JSON Web Token found",
                    token,
                    context=context,
                    discriminator=f"jwt:{m.start()}",
                )
