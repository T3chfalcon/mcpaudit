"""CFG: configuration security rules for MCP server launch definitions."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

from mcpaudit.core.artifacts import Artifact, ClientConfig, Document, ServerDefinition, ValueKind
from mcpaudit.core.enums import AffectedType, ArtifactKind, Confidence, Kind, Severity
from mcpaudit.core.registry import register
from mcpaudit.core.rule import RawEvidence, RawResult, Rule, RuleContext
from mcpaudit.rules._common import (
    POSIX_SHELLS,
    CommandLine,
    Token,
    basename,
    command_line,
    is_broad_root,
    is_interpreter,
    is_python,
    is_simple_invocation,
    is_temp_path,
    normalise_path,
    path_candidates,
    sensitive_path,
    server_result,
)
from mcpaudit.rules._meta import SPEC_SECURITY, SPEC_TOOLS, meta, mod

SERVER = (ArtifactKind.SERVER,)
CONTAINER_RUNTIMES = frozenset({"docker", "podman", "nerdctl"})
FILESYSTEM_SERVER = re.compile(
    r"(?:server-filesystem|mcp-server-filesystem|filesystem-server|fs-mcp)"
)


def _cmd(artifact: Artifact) -> CommandLine | None:
    return command_line(artifact) if isinstance(artifact, ServerDefinition) else None


def _loc(cl: CommandLine, token: Token | None):  # type: ignore[no-untyped-def]
    if token is not None and token.origin is not None:
        return token.origin.location
    return cl.location


# --- MCP-CFG-001 -------------------------------------------------------------------
@register
class ShellInlineScript(Rule):
    meta = meta(
        "MCP-CFG-001",
        "Shell interpreter launches an inline script",
        kind=Kind.FINDING,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        applies_to=SERVER,
        description="""The server is started by passing an inline script to a shell
            (sh -c, bash -c, cmd /c, powershell -Command). Whatever the script does runs with
            the user's privileges every time the MCP client starts, and shell syntax makes the
            real behaviour harder to review.""",
        detection_logic="""Parse command and args without executing them. Flag when the
            effective program is a shell and an inline-script flag is present. A script that is a
            single program invocation without shell metacharacters (the common Windows
            `cmd /c npx ...` wrapper) is reported at Low.""",
        limitations="""Scripts executed indirectly (a wrapper binary that calls a shell, or a
            script file on disk) are not visible. Shell parsing is approximate for cmd.exe and
            PowerShell quoting rules.""",
        impact="Arbitrary commands run at client start-up; review burden hides malicious steps.",
        remediation="""Invoke the server binary directly with an explicit argument list. If a
            shell wrapper is unavoidable (for example `cmd /c npx` on Windows), keep it to a
            single command with no chaining, pipes or substitutions.""",
        references=(SPEC_SECURITY,),
        cwe_ids=(78,),
        modifiers=(
            mod(
                "single-command",
                "script is one program invocation without metacharacters",
                Severity.LOW,
            ),
            mod(
                "encoded-command",
                "PowerShell -EncodedCommand hides the script content",
                Severity.HIGH,
            ),
        ),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        cl = _cmd(artifact)
        if cl is None or cl.shell_script is None:
            return
        flag = (cl.shell_flag or "").lower()
        mods: list[str] = []
        if flag in ("-encodedcommand", "-enc", "-ec", "-e") and cl.argv0 in ("powershell", "pwsh"):
            mods.append("encoded-command")
        elif is_simple_invocation(cl.shell_script):
            mods.append("single-command")
        yield server_result(
            cl.server,
            f"server is launched through `{cl.argv0} {cl.shell_flag}` with an inline script",
            location=cl.location,
            snippet=cl.shell_script,
            matched=f"{cl.argv0} {cl.shell_flag}",
            modifiers=mods,
        )


# --- MCP-CFG-002 -------------------------------------------------------------------
_DOWNLOADER = r"(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|fetch)"
_REMOTE_EXEC = re.compile(
    rf"(?i)\b{_DOWNLOADER}\b[^|\n]{{0,500}}\|\s{{0,5}}(?:sudo\s{{1,5}})?"
    r"(?:(?:ba|z|da|k|fi)?sh|python[0-9.]{0,4}|node|perl|ruby|iex|invoke-expression)\b"
    rf"|(?:<\(|\$\(|`)\s{{0,5}}{_DOWNLOADER}\b"
    rf"|\b(?:iex|invoke-expression)\b\s{{0,5}}\(?\s{{0,5}}(?:\(?\s{{0,5}}new-object|{_DOWNLOADER}\b)"
)


@register
class RemoteScriptExecution(Rule):
    meta = meta(
        "MCP-CFG-002",
        "Remote script piped into an interpreter",
        kind=Kind.FINDING,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        applies_to=SERVER,
        description="""The launch command downloads content from the network and executes it
            directly (for example `curl ... | sh`). Whoever controls the URL, or can tamper with
            the connection, runs code on this machine every time the client starts.""",
        detection_logic="""Join command and args into one string (no execution) and match a
            downloader (curl, wget, Invoke-WebRequest, ...) piped into a shell or interpreter,
            used in command/process substitution, or passed to Invoke-Expression.""",
        limitations="""Obfuscated forms (variables holding the URL, base64-encoded commands,
            downloads inside a separate script file) are not detected.""",
        impact="Remote code execution with the user's privileges on every client start.",
        remediation="""Install the server once from a trusted, pinned source, verify its
            integrity, and launch the installed binary directly.""",
        references=(SPEC_SECURITY,),
        cwe_ids=(494, 829),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        cl = _cmd(artifact)
        if cl is None:
            return
        text = " ".join(t.text for t in cl.tokens)[:20_000]
        m = _REMOTE_EXEC.search(text)
        if m:
            yield server_result(
                cl.server,
                "launch command downloads and executes remote content",
                location=cl.location,
                snippet=text,
                matched=m.group(0),
            )


# --- MCP-CFG-003 -------------------------------------------------------------------
ESCALATORS = frozenset({"sudo", "doas", "pkexec", "runas", "su", "gosu", "su-exec"})


@register
class PrivilegeEscalation(Rule):
    meta = meta(
        "MCP-CFG-003",
        "Privilege escalation at server launch",
        kind=Kind.FINDING,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        applies_to=SERVER,
        description="""The server is started through sudo, doas, pkexec, runas or su, so it runs
            with elevated privileges. Any flaw in the server, or any tool it exposes, then acts
            as root/administrator.""",
        detection_logic="""The effective program (after wrappers such as `env`) or a command
            inside an inline shell script is a privilege-escalation tool.""",
        limitations="Escalation performed inside the server binary itself is not visible.",
        impact="Server compromise or tool misuse becomes full system compromise.",
        remediation="""Run MCP servers as an unprivileged user. Grant only the specific
            capability or file permission the server needs.""",
        references=(SPEC_SECURITY,),
        cwe_ids=(250, 269),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        cl = _cmd(artifact)
        if cl is None:
            return
        hit = cl.argv0 if cl.argv0 in ESCALATORS else None
        if hit is None and cl.script_tokens:
            positions = [0] + [
                i + 1 for i, t in enumerate(cl.script_tokens) if t in ("|", ";", "&&", "||", "&")
            ]
            for i in positions:
                if i < len(cl.script_tokens) and basename(cl.script_tokens[i]) in ESCALATORS:
                    hit = basename(cl.script_tokens[i])
                    break
        if hit:
            yield server_result(
                cl.server,
                f"server is launched with `{hit}`",
                location=cl.location,
                snippet=cl.display(),
                matched=hit,
            )


# --- container helpers -------------------------------------------------------------
_VALUE_OPTS = frozenset(
    [
        "-e",
        "--env",
        "-v",
        "--volume",
        "--mount",
        "-p",
        "--publish",
        "--name",
        "--network",
        "--net",
        "-u",
        "--user",
        "-w",
        "--workdir",
        "--entrypoint",
        "--env-file",
        "-l",
        "--label",
        "--cap-add",
        "--cap-drop",
        "--device",
        "--security-opt",
        "--pid",
        "--ipc",
        "--uts",
        "--userns",
        "--memory",
        "-m",
        "--cpus",
        "--platform",
        "--add-host",
        "--dns",
        "-h",
        "--hostname",
        "--restart",
        "--runtime",
        "--tmpfs",
        "--ulimit",
        "--log-driver",
        "--log-opt",
        "--gpus",
        "--stop-signal",
        "--cgroupns",
        "--group-add",
        "--pull",
        "--health-cmd",
        "--shm-size",
        "--mac-address",
        "--ip",
        "--ip6",
        "--expose",
        "--volumes-from",
        "--link",
        "--sysctl",
        "--storage-opt",
        "--label-file",
        "--cidfile",
        "--annotation",
        "--network-alias",
    ]
)


def container_run(
    cl: CommandLine,
) -> tuple[list[tuple[str, str | None, Token]], Token | None] | None:
    """Return ([(option, value, token)], image_token) for `docker|podman run ...`."""
    if cl.argv0 not in CONTAINER_RUNTIMES:
        return None
    args = cl.args_after_argv0
    i = 0
    while i < len(args) and args[i].text.startswith("-"):  # global options before subcommand
        i += 1
    if i >= len(args) or args[i].text not in ("run", "create"):
        if (
            i + 1 < len(args)
            and args[i].text == "container"
            and args[i + 1].text in ("run", "create")
        ):
            i += 1
        else:
            return None
    i += 1
    opts: list[tuple[str, str | None, Token]] = []
    while i < len(args):
        tok = args[i]
        text = tok.text
        if not text.startswith("-") or text == "-":
            return opts, tok
        if text == "--":
            return opts, args[i + 1] if i + 1 < len(args) else None
        if "=" in text and text.startswith("--"):
            name, value = text.split("=", 1)
            opts.append((name, value, tok))
        elif text in _VALUE_OPTS and i + 1 < len(args):
            opts.append((text, args[i + 1].text, args[i + 1]))
            i += 1
        elif re.match(r"^-[a-zA-Z]{2,}$", text) and text[-1] in "evpuwmlh":  # e.g. -it -e?
            opts.append((text, None, tok))
        else:
            opts.append((text, None, tok))
        i += 1
    return opts, None


DANGEROUS_CAPS = frozenset(
    {
        "ALL",
        "SYS_ADMIN",
        "NET_ADMIN",
        "SYS_PTRACE",
        "SYS_MODULE",
        "DAC_READ_SEARCH",
        "SYS_RAWIO",
        "DAC_OVERRIDE",
        "BPF",
        "PERFMON",
    }
)


# --- MCP-CFG-004 -------------------------------------------------------------------
@register
class PrivilegedContainer(Rule):
    meta = meta(
        "MCP-CFG-004",
        "Container runs with elevated privileges",
        kind=Kind.FINDING,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        applies_to=SERVER,
        description="""The server runs in a container started with options that weaken
            isolation: --privileged, dangerous --cap-add capabilities, host PID/network/IPC
            namespaces, disabled seccomp/AppArmor, root user or raw device access. Containers
            are often used precisely to sandbox untrusted MCP servers; these options undo that.""",
        detection_logic="""Parse `docker|podman|nerdctl run` options from the launch arguments
            and report each isolation-weakening option. `--privileged` is Critical.""",
        limitations="""Compose files, wrapper scripts, daemon defaults and images that switch
            user at runtime are not examined. `--user` absent (image default user) is not
            reported because the image's USER directive is unknown.""",
        impact="Container escape or direct host access from a compromised server.",
        remediation="""Remove --privileged and host namespace flags, drop capabilities
            (--cap-drop ALL), run as a non-root --user, and keep the default seccomp/AppArmor
            profiles.""",
        references=("https://docs.docker.com/engine/security/", SPEC_SECURITY),
        cwe_ids=(250,),
        modifiers=(
            mod("privileged", "--privileged disables nearly all isolation", Severity.CRITICAL),
        ),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        cl = _cmd(artifact)
        parsed = container_run(cl) if cl else None
        if cl is None or parsed is None:
            return
        opts, _image = parsed
        for name, value, tok in opts:
            reason = None
            mods: list[str] = []
            v = (value or "").strip()
            if name == "--privileged" and v.lower() not in ("false", "0"):
                reason, mods = "--privileged", ["privileged"]
            elif name == "--cap-add" and v.upper().removeprefix("CAP_") in DANGEROUS_CAPS:
                reason = f"--cap-add {v}"
            elif (
                name in ("--pid", "--network", "--net", "--ipc", "--uts", "--userns", "--cgroupns")
                and v.lower() == "host"
            ):
                reason = f"{name}=host"
            elif name == "--security-opt" and re.search(
                r"(?i)(seccomp[=:]unconfined|apparmor[=:]unconfined|label[=:]disable|"
                r"no-new-privileges[=:]false|systempaths=unconfined)",
                v,
            ):
                reason = f"--security-opt {v}"
            elif name in ("-u", "--user") and re.match(r"^(root|0)(:(root|0))?$", v):
                reason = f"{name} {v}"
            elif name == "--device":
                reason = f"--device {v}"
            if reason:
                yield server_result(
                    cl.server,
                    f"container started with `{reason}`",
                    location=_loc(cl, tok),
                    snippet=cl.display(),
                    matched=reason,
                    modifiers=mods,
                    discriminator=reason,
                )


# --- MCP-CFG-005 -------------------------------------------------------------------
def _mount_source(name: str, value: str) -> str | None:
    if name in ("-v", "--volume"):
        if re.match(r"^[A-Za-z]:[\\/]", value):  # Windows drive path C:\x:/y
            parts = value.split(":")
            return ":".join(parts[:2])
        return value.split(":", 1)[0]
    if name == "--mount":
        fields: dict[str, str] = {}
        for kv in value.split(","):
            key, _, val = kv.partition("=")
            fields[key.strip()] = val.strip()
        if fields.get("type", "volume") != "bind":
            return None
        return fields.get("source") or fields.get("src")
    return None


@register
class SensitiveHostMount(Rule):
    meta = meta(
        "MCP-CFG-005",
        "Sensitive host path mounted into a container",
        kind=Kind.FINDING,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        applies_to=SERVER,
        description="""A host path that contains credentials, system configuration, or that
            grants control of the host (the Docker socket, the filesystem root) is bind-mounted
            into the server's container.""",
        detection_logic="""Parse -v/--volume and --mount type=bind sources from `docker|podman
            run` arguments, normalise home-directory forms, and compare against the sensitive
            path list. Docker socket and `/` are Critical.""",
        limitations="""Named volumes and mounts defined outside the launch arguments (compose
            files, daemon config) are not resolved.""",
        impact="Credential theft or full host takeover from inside the container.",
        remediation="""Mount only the specific project directory the server needs, read-only
            where possible (`:ro`). Never mount the Docker socket or `/` into an MCP server.""",
        references=("https://docs.docker.com/engine/storage/bind-mounts/", SPEC_SECURITY),
        cwe_ids=(552, 250),
        modifiers=(
            mod(
                "host-control",
                "mount grants control of the host (docker socket or /)",
                Severity.CRITICAL,
            ),
        ),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        cl = _cmd(artifact)
        parsed = container_run(cl) if cl else None
        if cl is None or parsed is None:
            return
        for name, value, tok in parsed[0]:
            source = _mount_source(name, value or "")
            if not source:
                continue
            norm = normalise_path(source)
            label = sensitive_path(source)
            if norm == "/" or label == "Docker daemon socket":
                mods = ["host-control"]
                label = label or "the host filesystem root"
            elif is_broad_root(source):
                mods, label = [], "a whole home or system directory"
            elif label:
                mods = []
            else:
                continue
            yield server_result(
                cl.server,
                f"bind mount exposes {label} ({source}) to the container",
                location=_loc(cl, tok),
                snippet=cl.display(),
                matched=f"{name} {value}",
                modifiers=mods,
                discriminator=f"{name}={value}",
            )


# --- MCP-CFG-006 / 007 -------------------------------------------------------------
def _path_args(cl: CommandLine) -> Iterator[tuple[str, Token]]:
    if cl.argv0 in CONTAINER_RUNTIMES:  # container mounts are CFG-005's job
        return
    for tok in cl.args_after_argv0:
        for candidate in path_candidates(tok.text):
            yield candidate, tok


def _is_filesystem_server(cl: CommandLine) -> bool:
    return any(FILESYSTEM_SERVER.search(t.text.lower()) for t in cl.tokens) or bool(
        FILESYSTEM_SERVER.search(cl.server.name.lower())
    )


@register
class BroadFilesystemScope(Rule):
    meta = meta(
        "MCP-CFG-006",
        "Broad filesystem scope granted to server",
        kind=Kind.INDICATOR,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        applies_to=SERVER,
        description="""A launch argument passes a filesystem root or a whole home directory
            (/, ~, $HOME, C:\\, /Users) to the server. For servers that take allowed directories
            as arguments, this gives tools access to every file the user can read or write.""",
        detection_logic="""Path-like arguments (including --flag=path forms) are normalised
            and compared with root and home-directory forms. Confidence is high when the
            server is a known filesystem server, medium otherwise.""",
        limitations="""The meaning of an argument is server-specific: a broad path might be a
            working directory rather than an access grant. Requires manual validation.""",
        impact="Tools can read or modify credentials and files far outside the intended project.",
        remediation="Pass only the specific project directories the server needs.",
        references=(SPEC_SECURITY,),
        cwe_ids=(732,),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        cl = _cmd(artifact)
        if cl is None:
            return
        fs = _is_filesystem_server(cl)
        for path, tok in _path_args(cl):
            if is_broad_root(path):
                yield server_result(
                    cl.server,
                    f"argument grants broad filesystem scope: {path}",
                    location=_loc(cl, tok),
                    snippet=cl.display(),
                    matched=path,
                    discriminator=path,
                    confidence=Confidence.HIGH if fs else None,
                )


@register
class SensitivePathGranted(Rule):
    meta = meta(
        "MCP-CFG-007",
        "Sensitive path granted to server",
        kind=Kind.INDICATOR,
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        applies_to=SERVER,
        description="""A launch argument points the server at a location that holds
            credentials or sensitive configuration (~/.ssh, ~/.aws, /etc, .env files, browser
            profiles, MCP client configs).""",
        detection_logic="""Path-like arguments are normalised (home forms -> ~) and matched
            against a list of sensitive locations.""",
        limitations="""Argument semantics are server-specific; the list of sensitive locations
            is not exhaustive. Requires manual validation.""",
        impact="Credentials exposed to tools and, through prompt injection, to attackers.",
        remediation="Do not grant MCP servers access to credential stores or system config.",
        references=(SPEC_SECURITY,),
        cwe_ids=(552, 200),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        cl = _cmd(artifact)
        if cl is None:
            return
        fs = _is_filesystem_server(cl)
        for path, tok in _path_args(cl):
            label = sensitive_path(path)
            if label:
                yield server_result(
                    cl.server,
                    f"argument grants access to {label}: {path}",
                    location=_loc(cl, tok),
                    snippet=cl.display(),
                    matched=path,
                    discriminator=path,
                    confidence=Confidence.HIGH if fs else None,
                )


# --- MCP-CFG-008 -------------------------------------------------------------------
@register
class TempExecutable(Rule):
    meta = meta(
        "MCP-CFG-008",
        "Executable in a temporary or download location",
        kind=Kind.FINDING,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        applies_to=SERVER,
        description="""The server binary, or the script an interpreter runs, lives in a
            temporary or download directory (/tmp, ~/Downloads, %TEMP%). These locations are
            writable by other processes and are where unreviewed downloads land.""",
        detection_logic="""Check the effective program path, and for interpreters (node,
            python, ...) the first non-option argument, against temporary/download locations.""",
        limitations="""Only the path string is checked; real file permissions and ownership
            are not inspected.""",
        impact="Another process or download can replace the server binary.",
        remediation="Install servers to a stable, user-owned or system location and pin them.",
        references=(SPEC_SECURITY,),
        cwe_ids=(426, 427),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        cl = _cmd(artifact)
        if cl is None:
            return
        program = cl.tokens[cl.argv0_index]
        if is_temp_path(program.text):
            yield server_result(
                cl.server,
                f"server executable is in a temporary location: {program.text}",
                location=_loc(cl, program),
                matched=program.text,
            )
            return
        if is_interpreter(cl.argv0) or cl.argv0 in POSIX_SHELLS:
            script = next((t for t in cl.args_after_argv0 if not t.text.startswith("-")), None)
            if script is not None and is_temp_path(script.text):
                yield server_result(
                    cl.server,
                    f"server script is in a temporary location: {script.text}",
                    location=_loc(cl, script),
                    matched=script.text,
                )


# --- MCP-CFG-010 -------------------------------------------------------------------
_NODE_OPTS = re.compile(
    r"(?:^|\s)(?:--require|-r|--import|--loader|--experimental-loader|--inspect\S*)(?:[=\s]|$)"
)


@register
class LoaderInjectionEnv(Rule):
    meta = meta(
        "MCP-CFG-010",
        "Loader or runtime injection through environment variables",
        kind=Kind.FINDING,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        applies_to=SERVER,
        description="""The server's environment sets variables that make the dynamic loader or
            language runtime load extra code (LD_PRELOAD, DYLD_INSERT_LIBRARIES, NODE_OPTIONS
            --require, PYTHONSTARTUP, PERL5OPT, BASH_ENV, JAVA_TOOL_OPTIONS -javaagent). Code
            injected this way runs inside the server before it starts.""",
        detection_logic="""Inspect `env` keys of the server definition; for NODE_OPTIONS,
            JAVA_TOOL_OPTIONS and RUBYOPT inspect literal values for code-loading flags.
            PYTHONPATH and library search paths are reported only when they point at temporary
            locations.""",
        limitations="""Variables inherited from the parent environment, env files and
            runtime-resolved references are not visible.""",
        impact="Arbitrary code execution inside the server process.",
        remediation="""Remove code-loading variables from MCP server definitions. Debugging
            settings belong in a local, untracked configuration.""",
        references=(SPEC_SECURITY,),
        cwe_ids=(426, 94),
        modifiers=(
            mod(
                "search-path",
                "library/module search path points at a temporary location",
                Severity.MEDIUM,
            ),
        ),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ServerDefinition):
            return
        for key, cv in artifact.env:
            k = key.upper()
            v = cv.value
            reason = None
            mods: list[str] = []
            if (
                k
                in (
                    "LD_PRELOAD",
                    "LD_AUDIT",
                    "DYLD_INSERT_LIBRARIES",
                    "PYTHONSTARTUP",
                    "PERL5OPT",
                    "BASH_ENV",
                    "ENV",
                    "PYTHONINSPECT",
                )
                and cv.kind is not ValueKind.EMPTY
            ):
                reason = f"{key} is set"
            elif k == "NODE_OPTIONS" and _NODE_OPTS.search(v):
                reason = "NODE_OPTIONS loads extra code or enables the inspector"
            elif (
                k in ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS")
                and "-javaagent" in v
            ):
                reason = f"{key} loads a Java agent"
            elif k == "RUBYOPT" and re.search(r"(?:^|\s)-r", v):
                reason = "RUBYOPT requires extra code"
            elif k in (
                "PYTHONPATH",
                "LD_LIBRARY_PATH",
                "DYLD_LIBRARY_PATH",
                "NODE_PATH",
                "PERL5LIB",
                "RUBYLIB",
            ) and any(is_temp_path(p) for p in re.split(r"[:;]", v) if p):
                reason, mods = f"{key} includes a temporary location", ["search-path"]
            if reason:
                yield server_result(
                    artifact,
                    reason,
                    location=cv.location,
                    snippet=f"{key}={v}",
                    matched=key,
                    modifiers=mods,
                    discriminator=key,
                )


# --- MCP-CFG-011 -------------------------------------------------------------------
_TLS_ENV_FALSE = {
    "NODE_TLS_REJECT_UNAUTHORIZED": ("0", "false"),
    "PYTHONHTTPSVERIFY": ("0", "false"),
    "NPM_CONFIG_STRICT_SSL": ("false", "0"),
    "UV_INSECURE_HOST": None,
}
_TLS_ENV_TRUE = ("GIT_SSL_NO_VERIFY", "CURL_INSECURE", "HTTPX_NO_VERIFY", "SSL_NO_VERIFY")
_TLS_ENV_EMPTY = ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "SSL_CERT_FILE")
_TLS_FLAGS = frozenset(
    {
        "--insecure",
        "--no-verify-ssl",
        "--disable-ssl-verification",
        "--ssl-no-verify",
        "--tls-skip-verify",
        "--skip-tls-verify",
        "--insecure-skip-tls-verify",
        "--no-check-certificate",
        "--strict-ssl=false",
        "--tls-verify=false",
        "--verify=false",
        "--no-ssl-verify",
    }
)


@register
class TlsVerificationDisabled(Rule):
    meta = meta(
        "MCP-CFG-011",
        "TLS certificate verification disabled",
        kind=Kind.FINDING,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        applies_to=SERVER,
        description="""Environment variables or arguments disable TLS certificate checks
            (NODE_TLS_REJECT_UNAUTHORIZED=0, PYTHONHTTPSVERIFY=0, --insecure, curl -k). Any
            network peer can then impersonate the APIs the server talks to and read or alter
            credentials and data.""",
        detection_logic="""Match known variables with disabling values and known
            verification-disabling flags. `-k` counts only when the program is curl.""",
        limitations="Verification disabled inside server code or config files is not visible.",
        impact="Man-in-the-middle interception of server traffic, including credentials.",
        remediation="""Remove the setting. For private CAs, add the CA certificate
            (NODE_EXTRA_CA_CERTS, REQUESTS_CA_BUNDLE pointing to a bundle) instead of disabling
            verification.""",
        cwe_ids=(295,),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ServerDefinition):
            return
        for key, cv in artifact.env:
            k, v = key.upper(), cv.value.strip().lower()
            hit = (
                (
                    k in _TLS_ENV_FALSE
                    and (_TLS_ENV_FALSE[k] is None or v in (_TLS_ENV_FALSE[k] or ()))
                )
                or (k in _TLS_ENV_TRUE and v in ("1", "true", "yes"))
                or (k in _TLS_ENV_EMPTY and cv.kind is ValueKind.EMPTY)
            )
            if hit:
                yield server_result(
                    artifact,
                    f"{key}={cv.value} disables certificate verification",
                    location=cv.location,
                    matched=f"{key}={cv.value}",
                    discriminator=key,
                )
        cl = command_line(artifact)
        if cl is None:
            return
        curl = cl.argv0 == "curl" or "curl" in cl.script_tokens
        for tok in cl.tokens:
            t = tok.text.lower()
            if t in _TLS_FLAGS or (curl and t == "-k"):
                yield server_result(
                    artifact,
                    f"argument `{tok.text}` disables certificate verification",
                    location=_loc(cl, tok),
                    snippet=cl.display(),
                    matched=tok.text,
                    discriminator=t,
                )


# --- MCP-CFG-012 -------------------------------------------------------------------
@register
class DuplicateServerKeys(Rule):
    meta = meta(
        "MCP-CFG-012",
        "Duplicate keys in MCP server definitions",
        kind=Kind.FINDING,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        applies_to=(ArtifactKind.CLIENT_CONFIG,),
        description="""The same server name, or the same field inside a server definition,
            appears more than once in one JSON object. JSON parsers disagree on which value
            wins, so a reviewer (or review tool) can see one definition while the client runs
            another.""",
        detection_logic="""The position-tracking parser records every duplicate key. Report
            duplicates whose parent object is a server map or a server definition.""",
        limitations="TOML cannot contain duplicate keys (the parser rejects them).",
        impact="A hidden server definition or argument can shadow the reviewed one.",
        remediation="Remove the duplicate entries so each name and field appears once.",
        cwe_ids=(436,),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ClientConfig) or not artifact.duplicate_keys:
            return
        server_ptrs = {s.location.pointer for s in artifact.servers}
        maps = {p.rsplit("/", 1)[0] for p in server_ptrs}
        for dup in artifact.duplicate_keys:
            in_server = dup.pointer in server_ptrs or any(
                dup.pointer.startswith(p + "/") for p in server_ptrs
            )
            if dup.pointer not in maps and not in_server:
                continue
            what = "server" if dup.pointer in maps else "field"
            lines = ", ".join(str(loc.line) for loc in dup.locations if loc.line)
            yield RawResult(
                location=dup.locations[-1],
                affected_type=AffectedType.CLIENT,
                affected_name=artifact.path,
                evidence=RawEvidence(
                    summary=f"duplicate {what} key `{dup.key}` (lines {lines})", matched=dup.key
                ),
                discriminator=f"{dup.pointer}/{dup.key}",
            )


# --- MCP-CFG-014 -------------------------------------------------------------------
_INLINE_FLAGS = {
    "node": {"-e", "--eval", "-p", "--print"},
    "nodejs": {"-e", "--eval", "-p", "--print"},
    "bun": {"-e", "--eval", "-p", "--print"},
    "deno": {"eval"},
    "perl": {"-e", "-E"},
    "ruby": {"-e"},
    "php": {"-r"},
    "osascript": {"-e"},
}


@register
class InlineInterpreterCode(Rule):
    meta = meta(
        "MCP-CFG-014",
        "Inline interpreter code in launch command",
        kind=Kind.FINDING,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        applies_to=SERVER,
        description="""The server is started by passing source code directly to an interpreter
            (node -e, python -c, deno eval, perl -e). The code is easy to overlook in a config
            review and runs with the user's privileges at every client start.""",
        detection_logic="""The effective program is an interpreter and an inline-code flag
            (-e, --eval, -c, -r, eval) is present among its arguments.""",
        limitations="Code loaded from files, or through `-m module` entry points, is not inspected.",
        impact="Arbitrary code execution hidden inside configuration.",
        remediation="Put the code in a reviewed, version-controlled script or package and run that.",
        references=(SPEC_SECURITY,),
        cwe_ids=(94,),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        cl = _cmd(artifact)
        if cl is None:
            return
        flags = {"-c"} if is_python(cl.argv0) else _INLINE_FLAGS.get(cl.argv0, set())
        args = cl.args_after_argv0
        for i, tok in enumerate(args):
            text = tok.text
            # Interpreter options end at the first positional argument (the script, or a
            # subcommand such as `deno eval`); later flags belong to the script itself.
            positional = not text.startswith("-")
            if text in flags or (text.startswith("--eval=") and "--eval" in flags):
                code = args[i + 1].text if i + 1 < len(args) else ""
                yield server_result(
                    cl.server,
                    f"`{cl.argv0} {text}` runs inline code",
                    location=_loc(cl, tok),
                    snippet=code or cl.display(),
                    matched=f"{cl.argv0} {text}",
                )
                return
            if positional:
                return


# --- MCP-CFG-016 -------------------------------------------------------------------
_AUTO_SETTINGS = {
    "enableAllProjectMcpServers": "Claude Code approves every server in .mcp.json without asking",
    "chat.tools.autoApprove": "VS Code approves all tool calls without asking",
    "chat.tools.global.autoApprove": "VS Code approves all tool calls without asking",
}


@register
class AutoApproval(Rule):
    meta = meta(
        "MCP-CFG-016",
        "Tool calls or servers approved automatically",
        kind=Kind.FINDING,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        applies_to=(ArtifactKind.SERVER, ArtifactKind.DOCUMENT),
        description="""The client is configured to run tools, or enable servers, without
            asking the user (Cline/Roo `autoApprove`/`alwaysAllow`, Claude Code
            `enableAllProjectMcpServers`, VS Code `chat.tools.autoApprove`). Human confirmation
            is the main control against prompt-injected tool calls.""",
        detection_logic="""Report non-empty auto-approve lists on server definitions (a `*`
            wildcard or `true` is High) and known global auto-approval settings set to true.""",
        limitations="""Only the documented keys listed in the rule are recognised; settings
            stored in client databases or UI state are not visible. Whether an approved tool
            is dangerous is assessed separately by TOOL rules when tool metadata is supplied.""",
        impact="Prompt injection can trigger tool calls with no human in the loop.",
        remediation="""Remove blanket auto-approval. Auto-approve only read-only tools you
            have reviewed, and keep confirmation for tools that write, execute or send data.""",
        references=(SPEC_TOOLS, SPEC_SECURITY),
        cwe_ids=(862,),
        modifiers=(mod("wildcard", "every tool (or every server) is approved", Severity.HIGH),),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if isinstance(artifact, ServerDefinition):
            if artifact.auto_approve:
                names = [v.value for v in artifact.auto_approve]
                wildcard = any(n.strip() in ("*", "all") for n in names)
                yield server_result(
                    artifact,
                    f"{len(names)} tool(s) auto-approved: {', '.join(names[:10])}",
                    location=artifact.auto_approve[0].location,
                    matched=", ".join(names[:10]),
                    modifiers=["wildcard"] if wildcard else [],
                )
        elif isinstance(artifact, Document) and isinstance(artifact.root, dict):
            for key, why in _AUTO_SETTINGS.items():
                if artifact.root.get(key) is True:
                    yield RawResult(
                        location=artifact.location(f"/{key}"),
                        affected_type=AffectedType.CLIENT,
                        affected_name=artifact.path,
                        evidence=RawEvidence(summary=f"`{key}: true`: {why}", matched=key),
                        modifiers=("wildcard",),
                        discriminator=key,
                    )
