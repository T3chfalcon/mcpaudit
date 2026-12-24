"""Normalised artifacts produced by ingestion and consumed by rules.

All artifacts are immutable. Every value that came from a scanned file keeps
its SourceLocation so findings can point back to it. Nothing in here is
ever executed or resolved against the host (environment references are
classified, never expanded).
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, ClassVar

from mcpaudit.core.enums import ArtifactKind, Transport
from mcpaudit.core.models import SourceLocation


class ValueKind(StrEnum):
    LITERAL = "literal"
    REFERENCE = "reference"  # ${VAR}, ${input:x}, $VAR, %VAR% ... never treated as a secret
    EMPTY = "empty"


# A value is a reference only if the *whole* value is a single reference, or a
# reference with a default (${VAR:-x}). Partial interpolation ("Bearer ${TOKEN}")
# is classified by REFERENCE_INSIDE so rules can tell "literal" from "templated".
_WHOLE_REFERENCE = re.compile(
    r"""^(?:
        \$\{[A-Za-z_][A-Za-z0-9_.:\-]{0,200}(?::-[^}]{0,200})?\}   # ${VAR} ${VAR:-d} ${input:x}
      | \$[A-Za-z_][A-Za-z0-9_]{0,200}                            # $VAR
      | %[A-Za-z_][A-Za-z0-9_]{0,200}%                            # %VAR%
      | \{\{\s{0,5}[A-Za-z_][A-Za-z0-9_.\-]{0,200}\s{0,5}\}\}     # {{var}}
    )$""",
    re.VERBOSE,
)
_REFERENCE_INSIDE = re.compile(r"\$\{[^}\s]{1,200}\}|\{\{[^}]{1,200}\}\}")


def classify_value(value: str) -> ValueKind:
    stripped = value.strip()
    if not stripped:
        return ValueKind.EMPTY
    if _WHOLE_REFERENCE.match(stripped):
        return ValueKind.REFERENCE
    return ValueKind.LITERAL


def contains_reference(value: str) -> bool:
    return _REFERENCE_INSIDE.search(value) is not None


@dataclass(frozen=True, slots=True)
class ConfigValue:
    """A scalar from a scanned file, stringified, with its origin."""

    value: str
    location: SourceLocation

    @property
    def kind(self) -> ValueKind:
        return classify_value(self.value)


@dataclass(frozen=True, slots=True)
class DuplicateKey:
    pointer: str  # pointer of the object containing the duplicate
    key: str
    locations: tuple[SourceLocation, ...]


class Artifact:
    """Base class. Subclasses set artifact_kind and provide target/file."""

    artifact_kind: ClassVar[ArtifactKind]

    @property
    def target(self) -> str:  # stable identifier used in CheckResult.target
        raise NotImplementedError

    @property
    def file(self) -> str:
        raise NotImplementedError


@dataclass(frozen=True, slots=True)
class Document(Artifact):
    """Any successfully parsed file. Secret rules scan every string in it."""

    artifact_kind: ClassVar[ArtifactKind] = ArtifactKind.DOCUMENT
    path: str
    format: str  # "json" | "toml" | "text"
    root: Any
    text: str
    positions: Mapping[str, tuple[int, int]] = field(default_factory=dict)
    duplicate_keys: tuple[DuplicateKey, ...] = ()

    @property
    def target(self) -> str:
        return f"file:{self.path}"

    @property
    def file(self) -> str:
        return self.path

    def location(self, pointer: str) -> SourceLocation:
        pos = self.positions.get(pointer)
        if pos is None:
            return SourceLocation(file=self.path, pointer=pointer)
        return SourceLocation(file=self.path, pointer=pointer, line=pos[0], column=pos[1])

    def iter_strings(self) -> Iterator[tuple[str, str | None, str]]:
        """Yield (pointer, parent_key, value) for every string scalar, deterministically.

        Object keys are yielded too (parent_key None, pointer of the member) because
        secrets are occasionally used as keys. Iterative to avoid recursion limits.
        """
        stack: list[tuple[str, str | None, Any]] = [("", None, self.root)]
        while stack:
            pointer, key, node = stack.pop()
            if isinstance(node, str):
                yield pointer, key, node
            elif isinstance(node, dict):
                children = []
                for k, v in node.items():
                    child_ptr = f"{pointer}/{escape_pointer(str(k))}"
                    yield child_ptr, None, str(k)
                    children.append((child_ptr, str(k), v))
                stack.extend(reversed(children))
            elif isinstance(node, list):
                stack.extend((f"{pointer}/{i}", key, v) for i, v in reversed(list(enumerate(node))))


def escape_pointer(token: str) -> str:
    """RFC 6901 escaping for one reference token."""
    return token.replace("~", "~0").replace("/", "~1")


@dataclass(frozen=True, slots=True)
class ServerDefinition(Artifact):
    artifact_kind: ClassVar[ArtifactKind] = ArtifactKind.SERVER
    name: str
    client_format: str
    transport: Transport
    location: SourceLocation
    command: ConfigValue | None = None
    args: tuple[ConfigValue, ...] = ()
    env: tuple[tuple[str, ConfigValue], ...] = ()
    url: ConfigValue | None = None
    headers: tuple[tuple[str, ConfigValue], ...] = ()
    disabled: bool = False
    auto_approve: tuple[ConfigValue, ...] = ()
    raw: Mapping[str, Any] = field(default_factory=dict)

    @property
    def target(self) -> str:
        return f"server:{self.name}@{self.location.file}"

    @property
    def file(self) -> str:
        return self.location.file


@dataclass(frozen=True, slots=True)
class ClientConfig(Artifact):
    """A file that defines MCP servers, with its client-wide settings."""

    artifact_kind: ClassVar[ArtifactKind] = ArtifactKind.CLIENT_CONFIG
    path: str
    client_format: str
    servers: tuple[ServerDefinition, ...]
    settings: Mapping[str, ConfigValue] = field(default_factory=dict)
    duplicate_keys: tuple[DuplicateKey, ...] = ()

    @property
    def target(self) -> str:
        return f"config:{self.path}"

    @property
    def file(self) -> str:
        return self.path


@dataclass(frozen=True, slots=True)
class ToolDefinition:
    name: str
    location: SourceLocation
    title: str | None = None
    description: ConfigValue | None = None
    input_schema: Mapping[str, Any] | None = None
    annotations: Mapping[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class ResourceDefinition:
    name: str
    location: SourceLocation
    uri: str | None = None
    description: ConfigValue | None = None


@dataclass(frozen=True, slots=True)
class PromptDefinition:
    name: str
    location: SourceLocation
    description: ConfigValue | None = None
    arguments: tuple[Mapping[str, Any], ...] = ()


@dataclass(frozen=True, slots=True)
class ToolCatalog(Artifact):
    artifact_kind: ClassVar[ArtifactKind] = ArtifactKind.TOOL_CATALOG
    path: str
    server_name: str | None
    tools: tuple[ToolDefinition, ...] = ()
    resources: tuple[ResourceDefinition, ...] = ()
    prompts: tuple[PromptDefinition, ...] = ()
    instructions: ConfigValue | None = None

    @property
    def target(self) -> str:
        return f"catalog:{self.server_name or '?'}@{self.path}"

    @property
    def file(self) -> str:
        return self.path


@dataclass(frozen=True, slots=True)
class Dependency:
    name: str
    spec: str  # raw version spec as written ("^1.2.0", "==2.0", "" ...)
    location: SourceLocation
    dev: bool = False
    source: str = "registry"  # registry | git | url | path
    resolved_version: str | None = None  # exact version when known (lockfiles)


@dataclass(frozen=True, slots=True)
class DependencyManifest(Artifact):
    artifact_kind: ClassVar[ArtifactKind] = ArtifactKind.DEPENDENCY_MANIFEST
    path: str
    ecosystem: str  # "npm" | "pypi"
    manifest_type: str  # package.json | package-lock.json | requirements.txt | pyproject.toml
    dependencies: tuple[Dependency, ...] = ()
    is_lockfile: bool = False
    scripts: tuple[tuple[str, ConfigValue], ...] = ()
    options: tuple[ConfigValue, ...] = ()  # e.g. --extra-index-url lines in requirements

    @property
    def target(self) -> str:
        return f"manifest:{self.path}"

    @property
    def file(self) -> str:
        return self.path


@dataclass(frozen=True, slots=True)
class OAuthMetadata(Artifact):
    artifact_kind: ClassVar[ArtifactKind] = ArtifactKind.OAUTH_METADATA
    path: str
    metadata_type: str  # authorization_server | protected_resource | client
    data: Mapping[str, Any]
    location: SourceLocation

    @property
    def target(self) -> str:
        return f"oauth:{self.metadata_type}@{self.path}"

    @property
    def file(self) -> str:
        return self.path


@dataclass(frozen=True, slots=True)
class ArtifactSet(Artifact):
    """Everything found in one scan, for cross-artifact rules."""

    artifact_kind: ClassVar[ArtifactKind] = ArtifactKind.ARTIFACT_SET
    artifacts: tuple[Artifact, ...]

    @property
    def target(self) -> str:
        return "scan"

    @property
    def file(self) -> str:
        return ""

    def of_kind(self, kind: ArtifactKind) -> tuple[Artifact, ...]:
        return tuple(a for a in self.artifacts if a.artifact_kind is kind)

    @property
    def servers(self) -> tuple[ServerDefinition, ...]:
        return tuple(a for a in self.artifacts if isinstance(a, ServerDefinition))

    @property
    def catalogs(self) -> tuple[ToolCatalog, ...]:
        return tuple(a for a in self.artifacts if isinstance(a, ToolCatalog))
