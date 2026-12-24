"""Dependency manifest adapters: package.json, package-lock.json,
requirements*.txt, pyproject.toml, and MCP registry server.json packages.

PEP 508 strings are parsed with `packaging` (pure parsing; environment
markers are never evaluated). Nothing is installed or resolved.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from mcpaudit.core.artifacts import (
    ConfigValue,
    Dependency,
    DependencyManifest,
    Document,
    escape_pointer,
)
from mcpaudit.core.models import Diagnostic, SourceLocation

_NPM_DEP_SECTIONS = (
    ("dependencies", False),
    ("optionalDependencies", False),
    ("peerDependencies", False),
    ("devDependencies", True),
)
_EXACT_NPM = re.compile(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?$")


def _str(value: Any) -> str:
    return value if isinstance(value, str) else ""


def npm_source(spec: str) -> str:
    s = spec.strip().lower()
    if s.startswith(("git+", "git://", "github:", "gitlab:", "bitbucket:")) or re.match(
        r"^[a-z0-9_.\-]+/[a-z0-9_.\-]+(#.*)?$", s
    ):
        return "git"
    if s.startswith(("http://", "https://")):
        return "url"
    if s.startswith(("file:", "link:", "workspace:", ".", "/", "~")):
        return "path"
    return "registry"


def _package_json(doc: Document, root: Mapping[str, Any]) -> DependencyManifest:
    deps: list[Dependency] = []
    for section, dev in _NPM_DEP_SECTIONS:
        block = root.get(section)
        if not isinstance(block, dict):
            continue
        for name, spec in block.items():
            spec_text = spec if isinstance(spec, str) else ""
            ptr = f"/{section}/{escape_pointer(str(name))}"
            deps.append(
                Dependency(
                    name=str(name),
                    spec=spec_text,
                    location=doc.location(ptr),
                    dev=dev,
                    source=npm_source(spec_text),
                    resolved_version=spec_text.lstrip("v") if _EXACT_NPM.match(spec_text) else None,
                )
            )
    scripts: list[tuple[str, ConfigValue]] = []
    raw_scripts = root.get("scripts")
    if isinstance(raw_scripts, dict):
        for name, cmd in raw_scripts.items():
            if isinstance(cmd, str):
                ptr = f"/scripts/{escape_pointer(str(name))}"
                scripts.append((str(name), ConfigValue(cmd, doc.location(ptr))))
    return DependencyManifest(
        path=doc.path,
        ecosystem="npm",
        manifest_type="package.json",
        dependencies=tuple(deps),
        scripts=tuple(scripts),
    )


def _package_lock(doc: Document, root: Mapping[str, Any]) -> DependencyManifest:
    deps: list[Dependency] = []
    packages = root.get("packages")
    if isinstance(packages, dict):  # lockfile v2 / v3
        for key, meta in packages.items():
            if not key or not isinstance(meta, dict) or "node_modules/" not in key:
                continue
            name = key.rsplit("node_modules/", 1)[1]
            version = _str(meta.get("version"))
            ptr = f"/packages/{escape_pointer(key)}"
            resolved = _str(meta.get("resolved"))
            source = "registry"
            if resolved.startswith(("git+", "git://")):
                source = "git"
            elif meta.get("link") is True:
                source = "path"
            deps.append(
                Dependency(
                    name=name,
                    spec=version,
                    location=doc.location(ptr),
                    dev=meta.get("dev") is True,
                    source=source,
                    resolved_version=version or None,
                )
            )
    elif isinstance(root.get("dependencies"), dict):  # lockfile v1
        for name, meta in root["dependencies"].items():
            if isinstance(meta, dict) and isinstance(meta.get("version"), str):
                ptr = f"/dependencies/{escape_pointer(str(name))}"
                deps.append(
                    Dependency(
                        name=str(name),
                        spec=meta["version"],
                        location=doc.location(ptr),
                        dev=meta.get("dev") is True,
                        resolved_version=meta["version"],
                    )
                )
    return DependencyManifest(
        path=doc.path,
        ecosystem="npm",
        manifest_type="package-lock.json",
        dependencies=tuple(deps),
        is_lockfile=True,
    )


def pep508_dependency(text: str, location: SourceLocation, dev: bool = False) -> Dependency | None:
    try:
        req = Requirement(text)
    except InvalidRequirement:
        return None
    spec = str(req.specifier)
    source = "registry"
    if req.url:
        source = (
            "git"
            if req.url.startswith("git+")
            else ("path" if req.url.startswith("file:") else "url")
        )
        spec = req.url
    exact = [s for s in req.specifier if s.operator in ("==", "===") and "*" not in s.version]
    resolved = exact[0].version if len(exact) == 1 and len(req.specifier) == 1 else None
    return Dependency(
        name=canonicalize_name(req.name),
        spec=spec,
        location=location,
        dev=dev,
        source=source,
        resolved_version=resolved,
    )


def _requirements(doc: Document) -> tuple[DependencyManifest, list[Diagnostic]]:
    deps: list[Dependency] = []
    options: list[ConfigValue] = []
    diags: list[Diagnostic] = []
    for lineno, raw in enumerate(doc.text.splitlines(), start=1):
        line = re.sub(r"(^|\s)#.*$", "", raw).strip()
        if not line or line.endswith("\\"):
            continue
        loc = SourceLocation(file=doc.path, pointer="", line=lineno, column=1)
        if line.startswith("-"):
            if line.startswith(("-e ", "--editable")):
                target = line.split(None, 1)[1] if " " in line else ""
                deps.append(
                    Dependency(
                        name=target,
                        spec=target,
                        location=loc,
                        source="git" if target.startswith("git+") else "path",
                    )
                )
            else:
                options.append(ConfigValue(line, loc))
            continue
        if line.startswith(("git+", "http://", "https://")):
            deps.append(
                Dependency(
                    name=line,
                    spec=line,
                    location=loc,
                    source="git" if line.startswith("git+") else "url",
                )
            )
            continue
        dep = pep508_dependency(line, loc)
        if dep is None:
            diags.append(
                Diagnostic(
                    code="normalise.invalid_requirement",
                    file=doc.path,
                    message=f"unparseable requirement on line {lineno}",
                )
            )
            continue
        deps.append(dep)
    return (
        DependencyManifest(
            path=doc.path,
            ecosystem="pypi",
            manifest_type="requirements.txt",
            dependencies=tuple(deps),
            options=tuple(options),
        ),
        diags,
    )


def _pyproject(
    doc: Document, root: Mapping[str, Any]
) -> tuple[DependencyManifest | None, list[Diagnostic]]:
    deps: list[Dependency] = []
    diags: list[Diagnostic] = []
    loc = SourceLocation(file=doc.path)

    def add_pep508(items: Any, dev: bool, where: str) -> None:
        if not isinstance(items, list):
            return
        for i, item in enumerate(items):
            if not isinstance(item, str):
                continue
            dep = pep508_dependency(
                item, SourceLocation(file=doc.path, pointer=f"{where}/{i}"), dev
            )
            if dep is None:
                diags.append(
                    Diagnostic(
                        code="normalise.invalid_requirement",
                        file=doc.path,
                        message=f"unparseable requirement at {where}/{i}",
                    )
                )
            else:
                deps.append(dep)

    project = root.get("project")
    if isinstance(project, dict):
        add_pep508(project.get("dependencies"), False, "/project/dependencies")
        optional = project.get("optional-dependencies")
        if isinstance(optional, dict):
            for group, items in optional.items():
                add_pep508(items, False, f"/project/optional-dependencies/{escape_pointer(group)}")
    groups = root.get("dependency-groups")
    if isinstance(groups, dict):
        for group, items in groups.items():
            add_pep508(items, True, f"/dependency-groups/{escape_pointer(group)}")
    tool = root.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, dict) else None
    if isinstance(poetry, dict):
        for section, dev in (("dependencies", False), ("dev-dependencies", True)):
            block = poetry.get(section)
            if not isinstance(block, dict):
                continue
            for name, spec in block.items():
                if name.lower() == "python":
                    continue
                if isinstance(spec, dict):
                    source = (
                        "git"
                        if "git" in spec
                        else (
                            "path" if "path" in spec else ("url" if "url" in spec else "registry")
                        )
                    )
                    spec_text = str(spec.get("version", spec.get("git", spec.get("path", ""))))
                else:
                    source, spec_text = "registry", str(spec)
                deps.append(
                    Dependency(
                        name=canonicalize_name(name),
                        spec=spec_text,
                        location=loc,
                        dev=dev,
                        source=source,
                    )
                )
    if not deps and not isinstance(project, dict) and not isinstance(poetry, dict):
        return None, diags
    return (
        DependencyManifest(
            path=doc.path,
            ecosystem="pypi",
            manifest_type="pyproject.toml",
            dependencies=tuple(deps),
        ),
        diags,
    )


def _server_json(doc: Document, root: Mapping[str, Any]) -> list[DependencyManifest]:
    by_eco: dict[str, list[Dependency]] = {}
    packages = root.get("packages")
    if not isinstance(packages, list):
        return []
    for i, pkg in enumerate(packages):
        if not isinstance(pkg, dict):
            continue
        reg = pkg.get("registryType", pkg.get("registry_type", pkg.get("registry_name")))
        ident = pkg.get("identifier", pkg.get("name"))
        if not isinstance(reg, str) or not isinstance(ident, str):
            continue
        version = _str(pkg.get("version"))
        eco = {"npm": "npm", "pypi": "pypi"}.get(reg.lower(), reg.lower())
        by_eco.setdefault(eco, []).append(
            Dependency(
                name=canonicalize_name(ident) if eco == "pypi" else ident,
                spec=version,
                location=doc.location(f"/packages/{i}"),
                resolved_version=version or None,
            )
        )
    return [
        DependencyManifest(
            path=doc.path, ecosystem=eco, manifest_type="server.json", dependencies=tuple(deps)
        )
        for eco, deps in sorted(by_eco.items())
    ]


def is_server_json(root: Any) -> bool:
    if not isinstance(root, dict):
        return False
    schema = root.get("$schema")
    if isinstance(schema, str) and "server.schema.json" in schema:
        return True
    return (
        isinstance(root.get("name"), str)
        and (isinstance(root.get("packages"), list) or isinstance(root.get("remotes"), list))
        and "mcpServers" not in root
    )


def adapt(doc: Document) -> tuple[list[DependencyManifest], list[Diagnostic]]:
    name = doc.path.rsplit("/", 1)[-1].lower()
    root = doc.root
    if doc.format == "text":
        manifest, diags = _requirements(doc)
        return [manifest], diags
    if not isinstance(root, dict):
        return [], []
    if name == "package.json":
        return [_package_json(doc, root)], []
    if name in ("package-lock.json", "npm-shrinkwrap.json") or "lockfileVersion" in root:
        return [_package_lock(doc, root)], []
    if name == "pyproject.toml":
        pyproject, diags = _pyproject(doc, root)
        return ([pyproject] if pyproject else []), diags
    if is_server_json(root):
        return _server_json(doc, root), []
    return [], []
