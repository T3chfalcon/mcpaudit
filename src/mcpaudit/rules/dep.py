"""DEP: dependency and supply-chain rules.

Packages are never installed or resolved. Vulnerability matching uses the
offline OSV store; when it is missing the check is reported as skipped.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import PurePosixPath

from packaging.requirements import InvalidRequirement, Requirement

from mcpaudit.core.artifacts import Artifact, Dependency, DependencyManifest, ServerDefinition
from mcpaudit.core.enums import AffectedType, ArtifactKind, Confidence, Kind, Severity
from mcpaudit.core.models import SourceLocation
from mcpaudit.core.registry import register
from mcpaudit.core.rule import RawEvidence, RawResult, Rule, RuleContext, SkipCheck
from mcpaudit.rules._common import CommandLine, Token, command_line, server_result
from mcpaudit.rules._meta import SPEC_SECURITY, meta, mod
from mcpaudit.rules.cfg import CONTAINER_RUNTIMES, container_run

EXACT_NPM = re.compile(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?$")
COMMIT = re.compile(r"[#@]([0-9a-f]{40})$", re.I)
NPX_VALUE_FLAGS = frozenset(
    {"-p", "--package", "-c", "--call", "--registry", "--cache", "--userconfig"}
)
UVX_VALUE_FLAGS = frozenset(
    {
        "--from",
        "--with",
        "--python",
        "-p",
        "--index",
        "--extra-index-url",
        "--index-url",
        "--default-index",
        "--with-requirements",
        "-w",
        "--constraint",
        "-c",
        "--spec",
        "--python-preference",
        "--find-links",
        "-f",
        "--with-editable",
    }
)


@dataclass(frozen=True)
class LaunchPackage:
    ecosystem: str  # npm | pypi
    spec: str
    name: str
    version: str | None  # exact version when pinned
    pinned: bool
    token: Token


def _npm_spec(spec: str) -> tuple[str, str | None, bool]:
    """'@s/n@1.2.3' -> ('@s/n', '1.2.3', True). Non-registry specs pinned only by commit."""
    s = spec.strip()
    if s.startswith(("git+", "git:", "github:", "http://", "https://", "file:")):
        return s, None, bool(COMMIT.search(s))
    at = s.rfind("@")
    if at > 0:
        name, ver = s[:at], s[at + 1 :]
    else:
        name, ver = s, ""
    exact = bool(EXACT_NPM.match(ver))
    return name, (ver.lstrip("v") if exact else None), exact


def _pypi_spec(spec: str) -> tuple[str, str | None, bool]:
    s = spec.strip()
    if s.startswith(("git+", "http://", "https://", "file:")):
        return s, None, bool(re.search(r"@[0-9a-f]{40}(?:#|$)", s, re.I))
    if "@" in s and "==" not in s and " @ " not in s:  # uvx pkg@1.2.3 form
        name, ver = s.split("@", 1)
        s = f"{name}=={ver}"
    try:
        req = Requirement(s)
    except InvalidRequirement:
        return s, None, False
    exact = [x for x in req.specifier if x.operator in ("==", "===") and "*" not in x.version]
    if len(exact) == 1 and len(req.specifier) == 1:
        return req.name, exact[0].version, True
    return req.name, None, False


def _first_positional(
    args: list[Token], value_flags: frozenset[str]
) -> tuple[Token | None, dict[str, Token]]:
    flags: dict[str, Token] = {}
    i = 0
    while i < len(args):
        t = args[i].text
        if t == "--":
            return (args[i + 1] if i + 1 < len(args) else None), flags
        if t.startswith("-"):
            if "=" in t:
                k, _, v = t.partition("=")
                flags[k] = Token(v, args[i].origin)
            elif t in value_flags and i + 1 < len(args):
                flags[t] = args[i + 1]
                i += 1
            i += 1
            continue
        return args[i], flags
    return None, flags


def launch_packages(cl: CommandLine) -> list[LaunchPackage]:
    args = cl.args_after_argv0
    prog = cl.argv0
    out: list[LaunchPackage] = []
    if prog in ("pnpm", "yarn", "npm", "bun") and args and args[0].text in ("dlx", "exec", "x"):
        prog, args = "npx", args[1:]
    elif prog == "uv" and len(args) >= 2 and args[0].text == "tool" and args[1].text == "run":
        prog, args = "uvx", args[2:]
    elif prog == "pipx" and args and args[0].text == "run":
        prog, args = "pipx", args[1:]
    elif prog not in ("npx", "bunx", "uvx"):
        return out
    if prog in ("npx", "bunx"):
        pos, flags = _first_positional(args, NPX_VALUE_FLAGS)
        tok = flags.get("-p") or flags.get("--package") or pos
        if tok is not None:
            name, ver, pinned = _npm_spec(tok.text)
            out.append(LaunchPackage("npm", tok.text, name, ver, pinned, tok))
    else:
        pos, flags = _first_positional(args, UVX_VALUE_FLAGS)
        tok = flags.get("--from") or flags.get("--spec") or pos
        if tok is not None:
            name, ver, pinned = _pypi_spec(tok.text)
            out.append(LaunchPackage("pypi", tok.text, name, ver, pinned, tok))
    return out


def _tok_loc(cl: CommandLine, tok: Token) -> SourceLocation:
    return tok.origin.location if tok.origin is not None else cl.location


def _dep_result(m: DependencyManifest, dep: Dependency, summary: str, **kw) -> RawResult:  # type: ignore[no-untyped-def]
    return RawResult(
        location=dep.location,
        affected_type=AffectedType.PACKAGE,
        affected_name=f"{m.ecosystem}:{dep.name}",
        evidence=RawEvidence(
            summary=summary,
            matched=f"{dep.name} {dep.spec}".strip(),
            context=tuple(sorted(kw.pop("context", {}).items())),
        ),
        **kw,
    )


# --- MCP-DEP-001 -------------------------------------------------------------------
SEV_MODS = {
    Severity.CRITICAL: "advisory-critical",
    Severity.HIGH: "advisory-high",
    Severity.MEDIUM: "advisory-medium",
    Severity.LOW: "advisory-low",
}


@register
class VulnerableDependency(Rule):
    meta = meta(
        "MCP-DEP-001",
        "Known vulnerable package version",
        kind=Kind.FINDING,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        applies_to=(ArtifactKind.DEPENDENCY_MANIFEST, ArtifactKind.SERVER),
        description="""A dependency, or a package launched by an MCP server definition, is
            pinned to a version that is affected by a published advisory in the local OSV
            snapshot.""",
        detection_logic="""Exact versions (lockfiles, `==` pins, `pkg@1.2.3` launch specs)
            are matched against OSV ranges and version lists for npm and PyPI. Severity comes
            from the advisory's CVSS v3 base score (>=9 Critical, >=7 High, >=4 Medium, >0
            Low), else its GHSA label, else Medium. The check is skipped when no snapshot is
            installed.""",
        limitations="""Only exact versions are matched; ranges in manifests without a lockfile
            cannot be resolved offline (see DEP-003). Results are only as current as the
            snapshot (its age is shown in reports). Transitive dependencies are covered only
            through lockfiles. Whether the vulnerable code is reachable is not analysed.""",
        impact="Exploitable weaknesses in code that runs inside the MCP server.",
        remediation="Upgrade to a fixed version listed in the advisory and refresh the lockfile.",
        references=("https://osv.dev", "https://ossf.github.io/osv-schema/"),
        cwe_ids=(1395, 937),
        modifiers=(
            mod("advisory-critical", "advisory severity is critical", Severity.CRITICAL),
            mod("advisory-high", "advisory severity is high", Severity.HIGH),
            mod("advisory-medium", "advisory severity is medium", Severity.MEDIUM),
            mod("advisory-low", "advisory severity is low", Severity.LOW),
        ),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        db = ctx.vulndb
        if db is None or not db.is_available():
            raise SkipCheck("vulnerability database not installed (run `mcpaudit db import`)")
        if isinstance(artifact, DependencyManifest):
            if artifact.ecosystem not in ("npm", "pypi"):
                return
            for dep in artifact.dependencies:
                if not dep.resolved_version:
                    continue
                for adv in db.query(artifact.ecosystem, dep.name, dep.resolved_version):
                    yield _dep_result(
                        artifact,
                        dep,
                        f"{dep.name} {dep.resolved_version} is affected by {adv.id}: {adv.summary}",
                        modifiers=(SEV_MODS[adv.severity],) if adv.severity in SEV_MODS else (),
                        discriminator=adv.id,
                        context={
                            "advisory": adv.id,
                            "fixed": ", ".join(adv.fixed_versions) or "none listed",
                            "aliases": ", ".join(adv.aliases[:5]),
                        },
                    )
        elif isinstance(artifact, ServerDefinition):
            cl = command_line(artifact)
            if cl is None:
                return
            for pkg in launch_packages(cl):
                if not pkg.version:
                    continue
                for adv in db.query(pkg.ecosystem, pkg.name, pkg.version):
                    yield server_result(
                        artifact,
                        f"launched package {pkg.name} {pkg.version} is affected by "
                        f"{adv.id}: {adv.summary}",
                        location=_tok_loc(cl, pkg.token),
                        matched=pkg.spec,
                        modifiers=(SEV_MODS[adv.severity],) if adv.severity in SEV_MODS else (),
                        discriminator=adv.id,
                        context={
                            "advisory": adv.id,
                            "fixed": ", ".join(adv.fixed_versions) or "none listed",
                        },
                    )


# --- MCP-DEP-002 -------------------------------------------------------------------
@register
class UnpinnedLaunchPackage(Rule):
    meta = meta(
        "MCP-DEP-002",
        "Unpinned package executed at server launch",
        kind=Kind.FINDING,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        applies_to=(ArtifactKind.SERVER,),
        description="""The server is launched through a package runner (npx, bunx, pnpm dlx,
            uvx, pipx run) or a container image without a pinned version. Every client start
            can fetch and run a newer release, so a compromised or malicious update executes
            automatically.""",
        detection_logic="""Parse the runner's arguments to find the package spec. npm specs
            need an exact `@x.y.z`; PyPI specs need `==x.y` or `@x.y`; git specs need a full
            commit hash; container images need a digest (a fixed tag is reported at Low because
            tags are mutable).""",
        limitations="""Packages installed beforehand and launched by binary name are not
            visible here (use a lockfile and DEP-001/003). Runner flags not in the known list
            may confuse package detection.""",
        impact="Automatic execution of whatever version is published next (supply-chain attack).",
        remediation="""Pin an exact version (`npx -y pkg@1.2.3`, `uvx pkg==1.2.3`) or an image
            digest (`image@sha256:...`), and update deliberately after review.""",
        references=(SPEC_SECURITY, "https://slsa.dev/"),
        cwe_ids=(1357, 829),
        modifiers=(
            mod("mutable-tag", "container image uses a fixed but mutable tag", Severity.LOW),
        ),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ServerDefinition):
            return
        cl = command_line(artifact)
        if cl is None:
            return
        for pkg in launch_packages(cl):
            if not pkg.pinned:
                yield server_result(
                    artifact,
                    f"`{cl.argv0}` runs `{pkg.spec}` without a pinned version",
                    location=_tok_loc(cl, pkg.token),
                    snippet=cl.display(),
                    matched=pkg.spec,
                    discriminator=pkg.spec,
                )
        if cl.argv0 in CONTAINER_RUNTIMES:
            parsed = container_run(cl)
            image = parsed[1] if parsed else None
            if image is None or "@sha256:" in image.text:
                return
            ref = image.text.rsplit("/", 1)[-1]
            tag = ref.split(":", 1)[1] if ":" in ref else ""
            mods = [] if tag in ("", "latest") else ["mutable-tag"]
            what = "a mutable tag" if mods else "no tag or `latest`"
            yield server_result(
                artifact,
                f"container image `{image.text}` uses {what} and no digest",
                location=_tok_loc(cl, image),
                snippet=cl.display(),
                matched=image.text,
                modifiers=mods,
                discriminator=image.text,
            )


# --- MCP-DEP-003 -------------------------------------------------------------------
def _loose(m: DependencyManifest, dep: Dependency) -> bool:
    if dep.source == "path":
        return False
    if dep.source in ("git", "url"):
        return not COMMIT.search(dep.spec) and not re.search(r"#sha256=", dep.spec)
    if m.ecosystem == "npm":
        return not EXACT_NPM.match(dep.spec.strip())
    return dep.resolved_version is None


@register
class LooseManifestVersions(Rule):
    meta = meta(
        "MCP-DEP-003",
        "Loosely pinned dependencies in manifest",
        kind=Kind.FINDING,
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        applies_to=(ArtifactKind.DEPENDENCY_MANIFEST,),
        description="""Dependencies are declared with ranges (^, ~, >=, *), without a version,
            or from git/URLs without a commit hash. Builds can silently pick up new releases,
            and vulnerability matching (DEP-001) cannot resolve an exact version.""",
        detection_logic="""One aggregated result per manifest listing loose entries. Reported
            as Informational when an npm lockfile sits in the same directory. Lockfiles and
            registry `server.json` files are not checked.""",
        limitations="""Python lockfiles (uv.lock, poetry.lock) are not read, so pyproject
            ranges are reported even when a lockfile pins them. Libraries legitimately use
            ranges; this rule matters most for deployed servers.""",
        impact="Non-reproducible builds; unreviewed dependency updates.",
        remediation="Commit a lockfile and install from it (`npm ci`, `uv sync --locked`), or pin exact versions.",
        references=("https://docs.npmjs.com/cli/configuring-npm/package-lock-json",),
        cwe_ids=(1357,),
        modifiers=(
            mod(
                "lockfile-present", "a lockfile in the same directory pins versions", Severity.INFO
            ),
        ),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if (
            not isinstance(artifact, DependencyManifest)
            or artifact.is_lockfile
            or artifact.manifest_type == "server.json"
        ):
            return
        loose = [d for d in artifact.dependencies if _loose(artifact, d)]
        if not loose:
            return
        folder = str(PurePosixPath(artifact.path).parent)
        lock = any(
            isinstance(a, DependencyManifest)
            and a.is_lockfile
            and a.ecosystem == artifact.ecosystem
            and str(PurePosixPath(a.path).parent) == folder
            for a in ctx.artifact_set.artifacts
        )
        names = ", ".join(f"{d.name} {d.spec or '(any)'}".strip() for d in loose[:10])
        more = f" and {len(loose) - 10} more" if len(loose) > 10 else ""
        yield RawResult(
            location=loose[0].location,
            affected_type=AffectedType.FILE,
            affected_name=artifact.path,
            evidence=RawEvidence(
                summary=f"{len(loose)} dependencies are not pinned: {names}{more}", matched=names
            ),
            modifiers=("lockfile-present",) if lock else (),
        )


# --- MCP-DEP-004 -------------------------------------------------------------------
DEFAULT_INDEXES = (
    "https://pypi.org/simple",
    "https://registry.npmjs.org",
    "https://pypi.python.org/simple",
    "https://files.pythonhosted.org",
)
INDEX_FLAGS = frozenset({"--index-url", "-i", "--index", "--default-index", "--registry"})
_INSTALL = re.compile(
    r"(?:^|\s)(?:npm|pnpm|yarn|bun)\s+(?:install|i|add|ci)\b|"
    r"(?:^|\s)(?:pip3?|uv\s+pip|python3?\s+-m\s+pip)\s+install\b"
)


def _index_issue(flag: str, value: str) -> str | None:
    if flag == "--extra-index-url":
        return "extra-index"
    if flag == "--trusted-host":
        return "trusted-host"
    if flag in INDEX_FLAGS and not value.rstrip("/").startswith(DEFAULT_INDEXES):
        return "custom-index"
    return None


def _scan_flags(tokens: list[str], *, pip_context: bool) -> list[tuple[str, str, str]]:
    """`-i` means --index-url only for pip; elsewhere (docker -i, npx -i) it is unrelated."""
    flags = INDEX_FLAGS | {"--extra-index-url", "--trusted-host"}
    if not pip_context:
        flags = flags - {"-i"}
    out = []
    for i, t in enumerate(tokens):
        flag, _, value = t.partition("=")
        if not value and i + 1 < len(tokens):
            value = tokens[i + 1]
        if flag in flags:
            issue = _index_issue(flag, value)
            if issue:
                out.append((issue, flag, value))
    return out


@register
class InstallOrUntrustedIndex(Rule):
    meta = meta(
        "MCP-DEP-004",
        "Install step or non-default package index",
        kind=Kind.FINDING,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        applies_to=(ArtifactKind.SERVER, ArtifactKind.DEPENDENCY_MANIFEST),
        description="""The launch command installs packages every time the server starts, or a
            launch command / requirements file adds a non-default package index.
            `--extra-index-url` is High: pip picks the highest version across indexes, which
            enables dependency confusion.""",
        detection_logic="""Look for `npm|pnpm|yarn|bun install/add/ci` and `pip install`
            sequences in launch commands, and --index-url / --extra-index-url /
            --trusted-host / --registry options in launch arguments and requirements files.""",
        limitations="Index configuration in pip.conf, .npmrc or environment variables is not examined.",
        impact="Code fetched from unexpected sources at install or launch time.",
        remediation="""Install once from a lockfile at build time; use a single trusted index
            (or an index proxy with name reservation) instead of --extra-index-url.""",
        references=("https://pip.pypa.io/en/stable/cli/pip_install/#finding-packages",),
        cwe_ids=(427, 829),
        modifiers=(
            mod("extra-index", "--extra-index-url enables dependency confusion", Severity.HIGH),
        ),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if isinstance(artifact, ServerDefinition):
            cl = command_line(artifact)
            if cl is None:
                return
            words = [t.text for t in cl.tokens] + list(cl.script_tokens)
            joined = " ".join(words)
            if _INSTALL.search(joined):
                yield server_result(
                    artifact,
                    "launch command installs packages at every start",
                    location=cl.location,
                    snippet=cl.display(),
                    matched="install",
                    discriminator="install",
                )
            pip = any(w in ("pip", "pip3") or w.endswith(("/pip", "/pip3")) for w in words)
            for issue, flag, value in _scan_flags(words, pip_context=pip):
                yield server_result(
                    artifact,
                    f"launch command uses `{flag} {value}`",
                    location=cl.location,
                    matched=f"{flag} {value}",
                    modifiers=["extra-index"] if issue == "extra-index" else [],
                    discriminator=f"{flag}={value}",
                )
        elif isinstance(artifact, DependencyManifest):
            for opt in artifact.options:
                for issue, flag, value in _scan_flags(opt.value.split(), pip_context=True):
                    yield RawResult(
                        location=opt.location,
                        affected_type=AffectedType.FILE,
                        affected_name=artifact.path,
                        evidence=RawEvidence(
                            summary=f"requirements option `{flag} {value}`",
                            matched=f"{flag} {value}",
                        ),
                        modifiers=("extra-index",) if issue == "extra-index" else (),
                        discriminator=f"{flag}={value}",
                    )


# --- MCP-DEP-005 (P1) --------------------------------------------------------------
KNOWN_PACKAGES: dict[str, tuple[str, ...]] = {
    "npm": (
        "@modelcontextprotocol/sdk",
        "@modelcontextprotocol/server-filesystem",
        "@modelcontextprotocol/server-github",
        "@modelcontextprotocol/server-memory",
        "@modelcontextprotocol/server-everything",
        "@modelcontextprotocol/server-sequential-thinking",
        "@modelcontextprotocol/server-puppeteer",
        "@modelcontextprotocol/server-brave-search",
        "@modelcontextprotocol/server-slack",
        "@modelcontextprotocol/server-postgres",
        "@modelcontextprotocol/server-google-maps",
        "@modelcontextprotocol/inspector",
        "@playwright/mcp",
        "@upstash/context7-mcp",
    ),
    "pypi": (
        "mcp",
        "fastmcp",
        "mcp-server-fetch",
        "mcp-server-git",
        "mcp-server-time",
        "mcp-server-sqlite",
    ),
}


def _distance(a: str, b: str, limit: int = 2) -> int:
    """Damerau-Levenshtein (optimal string alignment), early exit above `limit`."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1]


def lookalike(ecosystem: str, name: str) -> str | None:
    n = name.lower()
    for known in KNOWN_PACKAGES.get(ecosystem, ()):
        if n == known or len(known) < 6:
            continue
        if _distance(n, known) <= 2:
            return known
        if (
            n.startswith("@")
            and known.startswith("@")
            and n.split("/", 1)[-1] == known.split("/", 1)[-1]
            and _distance(n.split("/", 1)[0], known.split("/", 1)[0]) <= 2
        ):
            return known
    return None


@register
class PossibleTyposquat(Rule):
    meta = meta(
        "MCP-DEP-005",
        "Possible typosquat of a well-known MCP package",
        kind=Kind.INDICATOR,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        applies_to=(ArtifactKind.DEPENDENCY_MANIFEST, ArtifactKind.SERVER),
        description="""A package name is within two edits of a well-known MCP package (or uses
            the same package name under a look-alike scope) without being that package.
            Typosquatting is a common way to get malicious servers installed.""",
        detection_logic="""Damerau-Levenshtein distance <= 2 against a bundled list of
            well-known MCP packages (names of 6+ characters), plus look-alike npm scopes.""",
        limitations="""The bundled list is small and must be maintained; legitimately similar
            names (forks, plugins) will match.""",
        impact="Installing an attacker's package instead of the intended one.",
        remediation="Verify the exact package name and publisher before use.",
        cwe_ids=(1357,),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if isinstance(artifact, DependencyManifest):
            for dep in artifact.dependencies:
                known = lookalike(artifact.ecosystem, dep.name)
                if known:
                    yield _dep_result(
                        artifact, dep, f"`{dep.name}` resembles `{known}`", discriminator=dep.name
                    )
        elif isinstance(artifact, ServerDefinition):
            cl = command_line(artifact)
            if cl is None:
                return
            for pkg in launch_packages(cl):
                known = lookalike(pkg.ecosystem, pkg.name)
                if known:
                    yield server_result(
                        artifact,
                        f"launched package `{pkg.name}` resembles `{known}`",
                        location=_tok_loc(cl, pkg.token),
                        matched=pkg.name,
                        discriminator=pkg.name,
                    )


# --- MCP-DEP-006 (P1) --------------------------------------------------------------
LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "prepublish")
_RISKY_SCRIPT = re.compile(
    r"(?i)\b(?:curl|wget|node\s+-e|node\s+--eval|sh\s+-c|bash\s+-c|"
    r"powershell|iwr|invoke-webrequest|python3?\s+-c|eval)\b"
)


@register
class RiskyLifecycleScript(Rule):
    meta = meta(
        "MCP-DEP-006",
        "Install lifecycle script runs network or shell commands",
        kind=Kind.INDICATOR,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        applies_to=(ArtifactKind.DEPENDENCY_MANIFEST,),
        description="""package.json defines an install-time lifecycle script
            (preinstall/install/postinstall/prepare) that downloads content or runs inline
            shell or interpreter code. Such scripts run automatically on `npm install`.""",
        detection_logic="Match downloaders and inline-code invocations in lifecycle script values.",
        limitations="Scripts that call a local file are not followed into that file.",
        impact="Code execution on every machine that installs the package.",
        remediation="Remove network/shell steps from lifecycle scripts; install with `--ignore-scripts` where possible.",
        references=("https://docs.npmjs.com/cli/using-npm/scripts",),
        cwe_ids=(829,),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, DependencyManifest):
            return
        for name, cv in artifact.scripts:
            if name in LIFECYCLE and _RISKY_SCRIPT.search(cv.value):
                yield RawResult(
                    location=cv.location,
                    affected_type=AffectedType.FILE,
                    affected_name=artifact.path,
                    evidence=RawEvidence(
                        summary=f"`{name}` script runs `{cv.value[:120]}`",
                        snippet=cv.value,
                        matched=name,
                    ),
                    discriminator=name,
                )


# --- MCP-DEP-007 (P1) --------------------------------------------------------------
@register
class NonRegistrySource(Rule):
    meta = meta(
        "MCP-DEP-007",
        "Dependency from a non-registry source",
        kind=Kind.OBSERVATION,
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        applies_to=(ArtifactKind.DEPENDENCY_MANIFEST,),
        description="""Dependencies come from git repositories or tarball URLs rather than a
            package registry. These bypass registry provenance and advisory
            data.""",
        detection_logic="One aggregated observation per manifest listing git and URL dependencies.",
        limitations="Local path and workspace dependencies are not reported.",
        impact="Reduced provenance and no vulnerability coverage for these packages.",
        remediation="Prefer registry releases with pinned versions; pin git sources to full commits.",
        cwe_ids=(1357,),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, DependencyManifest) or artifact.is_lockfile:
            return
        odd = [d for d in artifact.dependencies if d.source in ("git", "url")]
        if odd:
            names = ", ".join(f"{d.name} ({d.source})" for d in odd[:10])
            yield RawResult(
                location=odd[0].location,
                affected_type=AffectedType.FILE,
                affected_name=artifact.path,
                evidence=RawEvidence(
                    summary=f"{len(odd)} dependencies bypass the registry: {names}", matched=names
                ),
            )


__all__ = ["LaunchPackage", "launch_packages", "lookalike"]
