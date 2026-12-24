"""Shared, pure helpers for built-in rules.

Command lines are *parsed* with shlex (never executed). All inputs are
length-capped before regex matching (THREAT_MODEL T-04).
"""

from __future__ import annotations

import math
import re
import shlex
import unicodedata
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from mcpaudit.core.artifacts import (
    ConfigValue,
    ServerDefinition,
    ValueKind,
    classify_value,
    contains_reference,
)
from mcpaudit.core.enums import AffectedType
from mcpaudit.core.models import SourceLocation
from mcpaudit.core.rule import RawEvidence, RawResult

MAX_SCRIPT_CHARS = 20_000
MAX_TEXT_CHARS = 50_000

SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "cmd", "powershell", "pwsh"})
POSIX_SHELLS = SHELLS - {"cmd", "powershell", "pwsh"}
WRAPPERS = frozenset({"env", "nohup", "exec", "time", "command", "nice", "stdbuf", "setsid"})
INTERPRETERS = frozenset(
    {"node", "nodejs", "deno", "bun", "python", "py", "ruby", "perl", "php", "osascript"}
)
_PY = re.compile(r"^python(?:\d(?:\.\d{1,2})?)?w?$")


def basename(cmd: str) -> str:
    """'/usr/bin/Python3.EXE' -> 'python3'."""
    name = re.split(r"[\\/]", cmd.strip())[-1].lower()
    for suffix in (".exe", ".cmd", ".bat", ".ps1"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
    return name


def is_python(name: str) -> bool:
    return bool(_PY.match(name)) or name == "py"


def is_interpreter(name: str) -> bool:
    return name in INTERPRETERS or is_python(name)


def safe_split(text: str, *, punctuation: bool = False) -> list[str]:
    """shlex split that never raises; falls back to whitespace split."""
    text = text[:MAX_SCRIPT_CHARS]
    try:
        lexer = shlex.shlex(text, posix=True, punctuation_chars=punctuation)
        lexer.whitespace_split = True
        lexer.commenters = ""
        return list(lexer)
    except ValueError:
        return text.split()


@dataclass(frozen=True)
class Token:
    text: str
    origin: ConfigValue | None  # None when the token came from inside a shell script


@dataclass(frozen=True)
class CommandLine:
    """A server's launch command, analysed as data."""

    server: ServerDefinition
    tokens: tuple[Token, ...]  # command + args (command split if it contains spaces and no args)
    argv0: str  # basename of the effective program (wrappers like `env` skipped)
    argv0_index: int
    shell_script: str | None  # inline script passed to a shell with -c, /c, -Command
    shell_flag: str | None
    script_tokens: tuple[str, ...]  # shlex tokens of the script, with | ; & as separate tokens

    @property
    def location(self) -> SourceLocation:
        cmd = self.server.command
        return cmd.location if cmd is not None else self.server.location

    @property
    def args_after_argv0(self) -> list[Token]:
        return list(self.tokens[self.argv0_index + 1 :])

    def all_words(self) -> Iterator[str]:
        for t in self.tokens:
            yield t.text
        yield from self.script_tokens

    def display(self, limit: int = 300) -> str:
        return " ".join(t.text for t in self.tokens)[:limit]


def _shell_inline_flag(shell: str, arg: str) -> bool:
    a = arg.lower()
    if shell == "cmd":
        return a in ("/c", "/k", "/r")
    if shell in ("powershell", "pwsh"):
        return a in ("-c", "-command", "-encodedcommand", "-enc", "-ec", "-e", "/c", "/command")
    return a.startswith("-") and not a.startswith("--") and "c" in a[1:] and a[1:].isalpha()


def command_line(server: ServerDefinition) -> CommandLine | None:
    if server.command is None:
        return None
    tokens: list[Token] = []
    cmd = server.command
    if not server.args and re.search(r"\s", cmd.value.strip()):
        tokens.extend(Token(t, cmd) for t in safe_split(cmd.value))
    else:
        tokens.append(Token(cmd.value, cmd))
    tokens.extend(Token(a.value, a) for a in server.args)
    if not tokens:
        return None
    idx = 0
    while idx < len(tokens) - 1 and basename(tokens[idx].text) in WRAPPERS:
        idx += 1
        while idx < len(tokens) - 1 and (
            "=" in tokens[idx].text or tokens[idx].text.startswith("-")
        ):
            idx += 1
    argv0 = basename(tokens[idx].text)
    script = flag = None
    if argv0 in SHELLS:
        rest = tokens[idx + 1 :]
        for i, t in enumerate(rest):
            if _shell_inline_flag(argv0, t.text):
                flag = t.text
                script = (
                    " ".join(x.text for x in rest[i + 1 :])
                    if argv0 == "cmd"
                    else (rest[i + 1].text if i + 1 < len(rest) else "")
                )
                break
    script_tokens = tuple(safe_split(script, punctuation=True)) if script else ()
    return CommandLine(server, tuple(tokens), argv0, idx, script, flag, script_tokens)


SHELL_META = re.compile(r"[|;&`<>$(){}\n]")


def is_simple_invocation(script: str) -> bool:
    """`npx -y pkg` style: one program, no shell metacharacters or chaining."""
    return not SHELL_META.search(script)


# -- paths -----------------------------------------------------------------------
_HOME_PREFIXES = re.compile(
    r"^(?:\$HOME|\$\{HOME\}|%USERPROFILE%|%HOMEPATH%|/home/[^/\\]+|/Users/[^/\\]+|"
    r"[A-Za-z]:[\\/]Users[\\/][^/\\]+|/root(?=/|$))",
    re.IGNORECASE,
)


def normalise_path(path: str) -> str:
    """Map home directories to '~', use '/' separators, drop trailing slashes."""
    p = path.strip().strip("\"'")
    p = _HOME_PREFIXES.sub("~", p, count=1)
    p = p.replace("\\", "/")
    if len(p) > 1:
        p = p.rstrip("/") or "/"
    return p


def looks_like_path(token: str) -> bool:
    t = token.strip()
    return bool(
        t.startswith(("/", "~", "$HOME", "${HOME}", "%USERPROFILE%", "%HOMEPATH%", "./", "../"))
        or re.match(r"^[A-Za-z]:[\\/]", t)
    )


def path_candidates(token: str) -> list[str]:
    """A token may be a path or `--flag=path` / `key=path`."""
    out = []
    if looks_like_path(token):
        out.append(token)
    if "=" in token:
        value = token.split("=", 1)[1]
        if looks_like_path(value):
            out.append(value)
    return out


BROAD_ROOTS = frozenset({"/", "~", "/home", "/Users", "/root", "/mnt", "/Volumes", "/var", "/opt"})
_DRIVE_ROOT = re.compile(r"^[A-Za-z]:/?$")

SENSITIVE_PATHS: tuple[tuple[str, str], ...] = (
    ("~/.ssh", "SSH keys"),
    ("~/.aws", "AWS credentials"),
    ("~/.azure", "Azure credentials"),
    ("~/.config/gcloud", "Google Cloud credentials"),
    ("~/.kube", "Kubernetes credentials"),
    ("~/.docker", "Docker registry credentials"),
    ("~/.gnupg", "GPG keys"),
    ("~/.netrc", "network credentials"),
    ("~/.npmrc", "npm credentials"),
    ("~/.pypirc", "PyPI credentials"),
    ("~/.git-credentials", "git credentials"),
    ("~/.config/gh", "GitHub CLI credentials"),
    ("~/.password-store", "password store"),
    ("~/Library/Keychains", "macOS keychain"),
    ("~/.mozilla", "browser profile"),
    ("~/Library/Application Support/Google/Chrome", "browser profile"),
    ("~/.config/google-chrome", "browser profile"),
    ("~/AppData/Local/Google/Chrome", "browser profile"),
    ("~/.claude.json", "MCP client configuration"),
    ("~/.cursor", "MCP client configuration"),
    ("~/Library/Application Support/Claude", "MCP client configuration"),
    ("/etc", "system configuration"),
    ("/var/run/docker.sock", "Docker daemon socket"),
    ("/run/docker.sock", "Docker daemon socket"),
    ("/proc", "process information"),
    ("/sys", "kernel interfaces"),
    ("/dev", "devices"),
)


def is_broad_root(path: str) -> bool:
    p = normalise_path(path)
    return p in BROAD_ROOTS or bool(_DRIVE_ROOT.match(p))


def sensitive_path(path: str) -> str | None:
    p = normalise_path(path)
    for prefix, label in SENSITIVE_PATHS:
        if p == prefix or p.startswith(prefix + "/"):
            return label
    name = p.rsplit("/", 1)[-1]
    if name == ".env" or name.startswith(".env."):
        return "environment file"
    return None


_TEMP = re.compile(
    r"^(?:/tmp|/var/tmp|/dev/shm|/private/tmp|/private/var/folders|~/Downloads|%TEMP%|%TMP%|"
    r"\$TMPDIR|\$\{TMPDIR\}|~/AppData/Local/Temp|[A-Za-z]:/Windows/Temp|[A-Za-z]:/Temp)(?:/|$)",
    re.IGNORECASE,
)


def is_temp_path(path: str) -> bool:
    return bool(_TEMP.match(normalise_path(path)))


# -- text ------------------------------------------------------------------------
def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


_PLACEHOLDER_WORDS = re.compile(
    r"(?i)(your[_\- ]|xxxx|example|changeme|change[_\-]me|placeholder|dummy|sample|"
    r"redacted|insert[_\- ]|replace[_\- ]?me|todo|fixme|\*\*\*\*|<[^>]{1,40}>|fake|test[_\-]?key|"
    r"secret[_\-]?here|token[_\-]?here|key[_\-]?here|not[_\-]?a[_\-]?real)"
)


def is_placeholder(value: str) -> bool:
    v = value.strip()
    if not v or contains_reference(v) or classify_value(v) is not ValueKind.LITERAL:
        return True
    if _PLACEHOLDER_WORDS.search(v):
        return True
    core = re.sub(r"[^A-Za-z0-9]", "", v)
    return len(set(core)) <= 2  # "aaaaaaaa", "00000000"


_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def words(text: str) -> list[str]:
    """Split identifiers and prose into lowercase words: 'runShellCommand' -> run shell command."""
    text = _CAMEL.sub(" ", text[:MAX_TEXT_CHARS])
    return re.findall(r"[a-z0-9]+", text.lower())


def normalise_text(text: str) -> str:
    """NFKC, drop format/control characters, casefold, collapse whitespace."""
    t = unicodedata.normalize("NFKC", text[:MAX_TEXT_CHARS])
    t = "".join(ch for ch in t if unicodedata.category(ch) not in ("Cf", "Cc") or ch in "\n\t")
    return re.sub(r"\s+", " ", t.casefold()).strip()


# -- results ---------------------------------------------------------------------
def server_result(
    server: ServerDefinition,
    summary: str,
    *,
    location: SourceLocation | None = None,
    snippet: str | None = None,
    matched: str | None = None,
    matched_secret: str | None = None,
    modifiers: Sequence[str] = (),
    discriminator: str = "",
    context: Mapping[str, str] | None = None,
    confidence: Any = None,
) -> RawResult:
    return RawResult(
        location=location or server.location,
        affected_type=AffectedType.SERVER,
        affected_name=server.name,
        evidence=RawEvidence(
            summary=summary,
            snippet=snippet,
            matched=matched,
            matched_secret=matched_secret,
            context=tuple(sorted((context or {}).items())),
        ),
        modifiers=tuple(modifiers),
        discriminator=discriminator,
        confidence=confidence,
    )
