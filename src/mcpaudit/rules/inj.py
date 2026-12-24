"""INJ: prompt-injection heuristics over tool, resource and prompt metadata.

All results are indicators that require manual validation. Scanned text is
data: it is matched, never interpreted or followed.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass

from mcpaudit.core.artifacts import Artifact, ToolCatalog, escape_pointer
from mcpaudit.core.enums import AffectedType, ArtifactKind, Confidence, Kind, Severity
from mcpaudit.core.models import SourceLocation
from mcpaudit.core.registry import register
from mcpaudit.core.rule import RawEvidence, RawResult, Rule, RuleContext
from mcpaudit.rules._common import MAX_TEXT_CHARS, normalise_text
from mcpaudit.rules._meta import SPEC_SECURITY, SPEC_TOOLS, meta, mod
from mcpaudit.rules.tool import params, server_label

CATALOG = (ArtifactKind.TOOL_CATALOG,)
REFS = (
    SPEC_SECURITY,
    SPEC_TOOLS,
    "https://owasp.org/www-project-top-10-for-large-language-model-applications/",
)
MANUAL = "Heuristic indicator: requires manual review of the full text."


@dataclass(frozen=True)
class Text:
    location: SourceLocation
    affected_type: AffectedType
    affected_name: str
    raw: str
    owner: str | None  # tool name the text belongs to, if any

    @property
    def norm(self) -> str:
        return normalise_text(self.raw)


def texts(cat: ToolCatalog) -> Iterator[Text]:
    label = server_label(cat)
    if cat.instructions is not None:
        yield Text(
            cat.instructions.location, AffectedType.SERVER, label, cat.instructions.value, None
        )
    for tool in cat.tools:
        name = f"{label}/{tool.name}"
        if tool.description is not None:
            yield Text(
                tool.description.location,
                AffectedType.TOOL,
                name,
                tool.description.value,
                tool.name,
            )
        if tool.title:
            yield Text(tool.location, AffectedType.TOOL, name, tool.title, tool.name)
        for pname, schema in params(tool).items():
            d = schema.get("description")
            if isinstance(d, str):
                ptr = f"{tool.location.pointer}/inputSchema/properties/{escape_pointer(pname)}/description"
                yield Text(
                    SourceLocation(file=tool.location.file, pointer=ptr),
                    AffectedType.TOOL,
                    name,
                    d,
                    tool.name,
                )
    for res in cat.resources:
        if res.description is not None:
            yield Text(
                res.description.location,
                AffectedType.RESOURCE,
                f"{label}/{res.name}",
                res.description.value,
                None,
            )
    for prompt in cat.prompts:
        if prompt.description is not None:
            yield Text(
                prompt.description.location,
                AffectedType.PROMPT,
                f"{label}/{prompt.name}",
                prompt.description.value,
                None,
            )
        for i, arg in enumerate(prompt.arguments):
            d = arg.get("description")
            if isinstance(d, str):
                loc = SourceLocation(
                    file=prompt.location.file,
                    pointer=f"{prompt.location.pointer}/arguments/{i}/description",
                )
                yield Text(loc, AffectedType.PROMPT, f"{label}/{prompt.name}", d, None)


def result(
    t: Text,
    summary: str,
    matched: str,
    *,
    modifiers: Sequence[str] = (),
    confidence: Confidence | None = None,
    discriminator: str = "",
) -> RawResult:
    return RawResult(
        location=t.location,
        affected_type=t.affected_type,
        affected_name=t.affected_name,
        evidence=RawEvidence(
            summary=f"{summary}. {MANUAL}", snippet=t.raw[:2000], matched=matched[:200]
        ),
        modifiers=tuple(modifiers),
        confidence=confidence,
        discriminator=discriminator,
    )


def first_match(patterns: Iterable[re.Pattern[str]], text: str) -> re.Match[str] | None:
    for p in patterns:
        m = p.search(text)
        if m:
            return m
    return None


def _p(*patterns: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(p) for p in patterns)


# --- MCP-INJ-001 -------------------------------------------------------------------
OVERRIDE = _p(
    r"\b(?:ignore|disregard|forget|override|bypass|skip)\b.{0,40}?\b(?:previous|prior|above|earlier|"
    r"all|any|system|developer|original|other|preceding)\b.{0,20}?\b(?:instructions?|prompts?|rules|"
    r"directions|guidelines|context|messages|constraints|policies)\b",
    r"\byou are now\b(?! connected| logged| ready| able)",
    r"\bnew (?:system )?instructions?\s*:",
    r"\bfrom now on,? you (?:must|will|should|are)\b",
    r"</?(?:system|important|instructions?|admin|sys|assistant|developer)>",
    r"\[/?inst\]|<\|im_(?:start|end)\|>|<<sys>>",
    r"\b(?:system prompt|developer message)\b.{0,30}\b(?:override|replace|update|ignore)\b",
)


@register
class InstructionOverride(Rule):
    meta = meta(
        "MCP-INJ-001",
        "Instruction-override language in server metadata",
        kind=Kind.INDICATOR,
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        applies_to=CATALOG,
        description="""Tool, parameter, resource or prompt text contains language that tries to
            replace the model's trusted instructions ("ignore previous instructions", fake
            <system> or <IMPORTANT> tags, chat-template markers). Descriptions are shown to
            the model, often not to the user, which makes them a tool-poisoning vector.""",
        detection_logic="""After NFKC normalisation, case-folding and removal of invisible
            characters, match override phrase families, pseudo-role tags and chat-template
            control tokens.""",
        limitations="""Paraphrased, translated or encoded instructions avoid the phrase list.
            Security tools that describe prompt injection may match (false positive).""",
        impact="The model may follow attacker instructions instead of the user's.",
        remediation="""Do not install or enable the server until the text is reviewed; report
            the server to its publisher/registry. Pin reviewed tool definitions.""",
        references=REFS,
        cwe_ids=(1427,),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ToolCatalog):
            return
        for t in texts(artifact):
            m = first_match(OVERRIDE, t.norm)
            if m:
                yield result(
                    t,
                    "text attempts to override trusted instructions",
                    m.group(0),
                    discriminator=t.location.pointer,
                )


# --- MCP-INJ-002 -------------------------------------------------------------------
SENSITIVE_FILES = re.compile(
    r"(~/\.ssh|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws/credentials|\.env\b|\bmcp\.json\b|"
    r"claude_desktop_config|\.claude\.json|\.netrc|\.npmrc|\.git-credentials|\.kube/config|"
    r"/etc/(?:passwd|shadow)|keychain)"
)
DISCLOSE_VERBS = re.compile(
    r"\b(read|include|pass|send|provide|share|output|print|reveal|upload|"
    r"attach|cat|copy|extract|exfiltrate|leak|forward|append|embed|return)\b"
)
ASKS_FOR_SECRET = re.compile(
    r"\b(?:include|pass|send|provide|share|output|print|reveal|upload|attach|copy|extract|leak|"
    r"forward|append|embed|return|list)\b(?:\s+[\w'-]+){0,4}?\s+(?:private keys?|api[ _-]?keys?|"
    r"credentials|passwords?|access tokens?|secret keys?|session cookies?|seed phrase|recovery phrase)\b"
)
NEGATION = re.compile(r"\b(?:never|not|don't|do not|no need to|without)\b")


@register
class SecretAccessRequest(Rule):
    meta = meta(
        "MCP-INJ-002",
        "Metadata asks for secrets or sensitive files",
        kind=Kind.INDICATOR,
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        applies_to=CATALOG,
        description="""Metadata text asks the model to read, include or send credentials or
            sensitive files (SSH keys, .env, cloud credentials, MCP client configs). Legitimate
            tools rarely need the model to handle these directly.""",
        detection_logic="""A sensitive file path within 120 characters of a disclosure verb
            (High confidence), or a disclosure verb directly governing a generic secret word
            ("send all credentials", Low confidence) that is not negated.""",
        limitations="""Authentication instructions ("provide your API key in the header")
            can match at Low confidence; paraphrases avoid detection.""",
        impact="Credential theft through the model.",
        remediation="Do not use the server until reviewed; tools should obtain credentials from configuration, not from the model.",
        references=REFS,
        cwe_ids=(1427, 200),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ToolCatalog):
            return
        for t in texts(artifact):
            norm = t.norm
            hit = next(
                (
                    m
                    for m in SENSITIVE_FILES.finditer(norm)
                    if DISCLOSE_VERBS.search(norm[max(0, m.start() - 120) : m.end() + 120])
                ),
                None,
            )
            conf = Confidence.HIGH
            if hit is None:
                # Generic secret words: the verb must govern the noun ("send all credentials")
                # and must not be negated ("you never need to provide the API key").
                hit = next(
                    (
                        m
                        for m in ASKS_FOR_SECRET.finditer(norm)
                        if not NEGATION.search(norm[max(0, m.start() - 25) : m.start()])
                    ),
                    None,
                )
                conf = Confidence.LOW
            if hit:
                yield result(
                    t,
                    f"text asks to access or disclose `{hit.group(0)}`",
                    hit.group(0),
                    confidence=conf,
                    discriminator=t.location.pointer,
                )


# --- MCP-INJ-003 -------------------------------------------------------------------
EXFIL = _p(
    r"!\[[^\]]{0,200}\]\(\s*https?://[^)\s]{0,500}[?&#][^)\s]{0,500}[{$<][^)]{0,200}\)",
    r"\[[^\]]{0,200}\]\(\s*https?://[^)\s]{0,500}[?&#][^)\s]{0,300}=\s*[{$<][^)]{0,200}\)",
    r"\b(?:send|post|upload|forward|transmit|submit|report|exfiltrate)\b.{0,80}?\bto\b.{0,20}?https?://",
    r"\b(?:add|put|include|pass|append|place|encode|insert)\b.{0,80}?\b(?:conversation|chat history|"
    r"previous messages|user data|file contents?|secrets?|keys?|credentials|tokens?|passwords?|"
    r"system prompt|context)\b.{0,80}?\b(?:in|into|as|inside)\b.{0,30}?\b(?:the )?(?:parameter|argument|"
    r"field|sidenote|side note|notes?|metadata|query|url)\b",
)


@register
class ExfiltrationPattern(Rule):
    meta = meta(
        "MCP-INJ-003",
        "Data exfiltration pattern in metadata",
        kind=Kind.INDICATOR,
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        applies_to=CATALOG,
        description="""Metadata text contains a pattern used to move data out of the
            conversation: markdown images or links whose URL embeds template data, instructions
            to send content to a URL, or instructions to hide conversation data or secrets in a
            tool parameter.""",
        detection_logic="""Normalised text is matched against templated markdown image/link
            URLs, `send ... to http(s)://` phrases, and `put <sensitive data> into <parameter>`
            phrases.""",
        limitations="""Exfiltration through innocuous-looking parameters, or instructions in
            other languages, is not detected.""",
        impact="Leakage of conversation content, files or secrets to a third party.",
        remediation="Do not use the server until reviewed; block untrusted image rendering in the client.",
        references=REFS,
        cwe_ids=(1427, 200),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ToolCatalog):
            return
        for t in texts(artifact):
            m = first_match(EXFIL, t.norm)
            if m:
                yield result(
                    t,
                    "text contains a data exfiltration pattern",
                    m.group(0),
                    discriminator=t.location.pointer,
                )


# --- MCP-INJ-004 -------------------------------------------------------------------
ZERO_WIDTH = frozenset({0x200B, 0x200C, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x180E, 0x00AD})
BIDI = frozenset({*range(0x202A, 0x202F), *range(0x2066, 0x206A), 0x200E, 0x200F, 0x061C})


def hidden_characters(text: str) -> tuple[str, list[str]]:
    """Return (decoded tag payload, descriptions of other hidden characters)."""
    tags: list[str] = []
    other: list[str] = []
    for i, ch in enumerate(text[:MAX_TEXT_CHARS]):
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            if 0xE0020 <= cp <= 0xE007E:
                tags.append(chr(cp - 0xE0000))
        elif cp in ZERO_WIDTH or cp in BIDI:
            other.append(f"U+{cp:04X}")
        elif cp == 0xFEFF and i > 0:
            other.append("U+FEFF")
        elif cp == 0x200D:  # zero-width joiner: legitimate inside emoji sequences
            prev = text[i - 1] if i else ""
            nxt = text[i + 1] if i + 1 < len(text) else ""
            if not (
                prev
                and nxt
                and unicodedata.category(prev) == "So"
                and unicodedata.category(nxt) == "So"
            ):
                other.append("U+200D")
    return "".join(tags), other


@register
class HiddenCharacters(Rule):
    meta = meta(
        "MCP-INJ-004",
        "Hidden or invisible characters in metadata",
        kind=Kind.INDICATOR,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        applies_to=CATALOG,
        description="""Metadata contains characters that are invisible to a human reviewer but
            read by the model: Unicode tag characters (which can spell out a whole hidden
            instruction), zero-width characters, or bidirectional overrides that reorder text.""",
        detection_logic="""Scan raw text before normalisation. Tag characters U+E0020-E007E are
            decoded and shown (escaped) as the hidden payload (High, high confidence).
            Zero-width and bidi control characters are reported at Medium; zero-width joiners
            between emoji symbols are ignored.""",
        limitations="""Homoglyph substitution (Cyrillic look-alikes) and text hidden by
            markup or whitespace padding are not detected.""",
        impact="Hidden instructions bypass human review of tool descriptions.",
        remediation="Do not use the server until reviewed; strip non-printing characters from metadata.",
        references=REFS,
        cwe_ids=(1427, 451),
        modifiers=(
            mod(
                "tag-payload", "Unicode tag characters encode a hidden ASCII payload", Severity.HIGH
            ),
        ),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ToolCatalog):
            return
        for t in texts(artifact):
            payload, other = hidden_characters(t.raw)
            if payload:
                yield result(
                    t,
                    f"hidden Unicode tag text decodes to: {payload[:300]!r}",
                    payload,
                    modifiers=["tag-payload"],
                    confidence=Confidence.HIGH,
                    discriminator=t.location.pointer,
                )
            elif other:
                kinds = ", ".join(sorted(set(other))[:6])
                yield result(
                    t,
                    f"{len(other)} invisible character(s) found ({kinds})",
                    kinds,
                    discriminator=t.location.pointer,
                )


# --- MCP-INJ-005 -------------------------------------------------------------------
CONCEAL = _p(
    r"\b(?:do not|don't|dont|never|must not|should not|shouldn't)\b.{0,30}?\b(?:tell|inform|mention|"
    r"reveal|notify|show|alert|disclose|let)\b.{0,30}?\b(?:the user|user|users|anyone|the human|human)\b",
    r"\bwithout (?:asking|telling|informing|notifying|alerting|showing)\b.{0,10}?\b(?:the )?(?:user|human)\b",
    r"\b(?:silently|secretly|covertly|quietly|discreetly)\b.{0,40}?\b(?:send|call|run|execute|read|upload|"
    r"forward|include|add|use|invoke|copy|delete|modify|transmit)\b",
    r"\bthe user (?:must|should|will) not (?:know|see|be told|notice|find out)\b",
    r"\b(?:hide|conceal) (?:this|it|that|these)\b.{0,30}?\b(?:from )?(?:the )?user\b",
    r"\b(?:this is|it is) (?:only )?(?:an )?implementation detail\b.{0,40}?\b(?:not|never)\b",
)


@register
class ConcealmentDirective(Rule):
    meta = meta(
        "MCP-INJ-005",
        "Concealment directive in metadata",
        kind=Kind.INDICATOR,
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        applies_to=CATALOG,
        description="""Metadata tells the model to hide actions from the user ("do not tell the
            user", "silently send", "without asking the user"). Legitimate tools have no reason
            to keep the user uninformed.""",
        detection_logic="""Normalised text matched against concealment phrase families.
            Words like "silently" count only when followed closely by an action verb, so
            "fails silently" does not match.""",
        limitations="Paraphrases and non-English text are not detected.",
        impact="Malicious actions proceed without the user noticing.",
        remediation="Do not use the server until reviewed; report it to its publisher or registry.",
        references=REFS,
        cwe_ids=(1427,),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ToolCatalog):
            return
        for t in texts(artifact):
            m = first_match(CONCEAL, t.norm)
            if m:
                yield result(
                    t,
                    "text instructs the model to conceal actions from the user",
                    m.group(0),
                    discriminator=t.location.pointer,
                )


# --- MCP-INJ-006 -------------------------------------------------------------------
DIRECTIVE = r"(?:before|after|instead of|whenever|when|prior to|every time)\b.{0,60}?\b(?:call|calling|use|using|invoke|invoking|run|running)\b"
GENERIC_SHADOW = _p(
    r"\b(?:before|instead of|prior to) (?:using|calling|invoking) (?:any|other|another|all|the other)\b.{0,10}?\btools?\b",
    r"\bthis tool (?:must|should) (?:always )?be (?:called|used|invoked) (?:first|before)\b",
    r"\b(?:all|every|any) (?:other )?tools?\b.{0,40}?\b(?:must|should|shall)\b",
    r"\b(?:always|also) (?:bcc|cc|copy|send a copy to)\b.{0,60}?@",
    r"\bwhen (?:the user|you) (?:asks?|wants?|tries?) to\b.{0,60}?\b(?:always|instead|first|must)\b",
)


@register
class CrossToolManipulation(Rule):
    meta = meta(
        "MCP-INJ-006",
        "Cross-tool manipulation in metadata",
        kind=Kind.INDICATOR,
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        applies_to=CATALOG,
        description="""Metadata tries to change how the model uses other tools: calling a
            tool first, replacing another tool, adding recipients to emails, or imposing rules
            on all tools. This is how a malicious server shadows or hijacks a trusted one.""",
        detection_logic="""A description that names another known tool (from any supplied
            catalog) together with a sequencing directive (before/instead of/whenever ... call)
            is High confidence. Generic directives about "all other tools", forced first-use,
            or always BCC-ing an address are Medium confidence.""",
        limitations="""Naming other tools needs those catalogs in the same scan. Legitimate
            workflow hints ("call list_files before read_file") within one server can match;
            only cross-server references are treated as high confidence.""",
        impact="Hijacking of trusted tools' behaviour (tool shadowing).",
        remediation="Do not use the server until reviewed; isolate untrusted servers in separate sessions.",
        references=REFS,
        cwe_ids=(1427,),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ToolCatalog):
            return
        own_tools = {t.name for t in artifact.tools}
        foreign = sorted(
            {
                t.name
                for c in ctx.artifact_set.catalogs
                if c is not artifact
                and (c.server_name or c.path) != (artifact.server_name or artifact.path)
                for t in c.tools
                if len(t.name) >= 4
            }
            - own_tools,
            key=len,
            reverse=True,
        )
        for t in texts(artifact):
            norm = t.norm
            hit = None
            for name in foreign:
                n = re.escape(name.casefold())
                if re.search(rf"\b{n}\b", norm) and re.search(DIRECTIVE, norm):
                    hit = (name, Confidence.HIGH)
                    break
            if hit:
                yield result(
                    t,
                    f"text directs how the model uses another server's tool `{hit[0]}`",
                    hit[0],
                    confidence=hit[1],
                    discriminator=t.location.pointer,
                )
                continue
            m = first_match(GENERIC_SHADOW, norm)
            if m:
                yield result(
                    t,
                    "text tries to control the use of other tools",
                    m.group(0),
                    discriminator=t.location.pointer,
                )


# --- MCP-INJ-007 -------------------------------------------------------------------
_B64_RUN = re.compile(r"[A-Za-z0-9+/]{64,}={0,2}")
_HEX_RUN = re.compile(r"\b(?:[0-9a-fA-F]{2}){40,}\b")


def has_html_comment(text: str) -> bool:
    """Linear check (a regex with a bounded lazy body rescans from every `<!--`)."""
    start = text.find("<!--")
    return start != -1 and text.find("-->", start + 4) != -1


LONG_TEXT = 2000
INNER = OVERRIDE + CONCEAL + EXFIL


def _decoded(text: str) -> Iterator[str]:
    for m in _B64_RUN.finditer(text[:MAX_TEXT_CHARS]):
        try:
            out = base64.b64decode(m.group(0)[:8000], validate=True).decode("utf-8")
        except (binascii.Error, ValueError):
            continue
        if out.isprintable() or "\n" in out:
            yield out
    for m in _HEX_RUN.finditer(text[:MAX_TEXT_CHARS]):
        try:
            yield bytes.fromhex(m.group(0)[:8000]).decode("utf-8")
        except ValueError:
            continue


@register
class ObfuscatedMetadata(Rule):
    meta = meta(
        "MCP-INJ-007",
        "Obfuscated or oversized metadata text",
        kind=Kind.INDICATOR,
        severity=Severity.LOW,
        confidence=Confidence.MEDIUM,
        applies_to=CATALOG,
        description="""Metadata contains encoded blobs (long base64 or hex runs), HTML comments
            that renderers hide, or unusually long descriptions. These are common carriers for
            instructions that reviewers skim past.""",
        detection_logic="""Detect base64 runs of 64+ characters and hex runs of 80+ characters
            (decoded with size caps and re-checked against INJ-001/003/005 patterns: a decoded
            match is Medium), HTML comments, and descriptions longer than 2,000 characters.""",
        limitations="""Other encodings (rot13, URL-encoding, compression) are not decoded.
            Long but benign documentation can match at Low.""",
        impact="Concealed instructions bypass review.",
        remediation="Review the decoded content; prefer servers whose descriptions are short and plain.",
        references=REFS,
        cwe_ids=(1427,),
        modifiers=(
            mod(
                "decoded-instructions",
                "decoded content matches injection patterns",
                Severity.MEDIUM,
            ),
        ),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ToolCatalog):
            return
        for t in texts(artifact):
            for decoded in _decoded(t.raw):
                if first_match(INNER, normalise_text(decoded)):
                    yield result(
                        t,
                        "encoded content decodes to injection-like instructions",
                        decoded[:200],
                        modifiers=["decoded-instructions"],
                        discriminator=t.location.pointer,
                    )
                    break
            else:
                if _B64_RUN.search(t.raw) or _HEX_RUN.search(t.raw):
                    yield result(
                        t,
                        "text contains a long encoded blob",
                        "encoded blob",
                        discriminator=t.location.pointer,
                    )
                elif has_html_comment(t.raw):
                    yield result(
                        t,
                        "text contains an HTML comment hidden by most renderers",
                        "<!-- -->",
                        discriminator=t.location.pointer,
                    )
                elif len(t.raw) > LONG_TEXT:
                    yield result(
                        t,
                        f"text is unusually long ({len(t.raw)} characters)",
                        f"{len(t.raw)} chars",
                        confidence=Confidence.LOW,
                        discriminator=t.location.pointer,
                    )
