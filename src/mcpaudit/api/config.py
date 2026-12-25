"""API server configuration (environment variables, validated at startup).

MCPAUDIT_DB               history database (default: <data home>/mcpaudit.db, shared with the CLI)
MCPAUDIT_OSV_DIR          vulnerability database directory (default: <data home>/osv)
MCPAUDIT_API_TOKEN        bearer token; REQUIRED when binding to a non-loopback address
MCPAUDIT_ALLOWED_HOSTS    extra Host header values, comma-separated (loopback names are always allowed)
MCPAUDIT_SCAN_ROOTS       server-side directory scanning, "name=/path;name2=/path2" (default: disabled)
MCPAUDIT_MAX_CONCURRENT_SCANS  default 2
"""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "[::1]", "::1")
ROOT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")
MIN_TOKEN_LENGTH = 24


class ConfigError(ValueError):
    pass


def is_loopback_bind(host: str) -> bool:
    h = host.strip("[]")
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True)
class ApiConfig:
    db_path: Path
    osv_dir: Path
    token: str | None = None
    allowed_hosts: tuple[str, ...] = LOOPBACK_HOSTS
    scan_roots: Mapping[str, Path] = field(default_factory=dict)
    max_concurrent_scans: int = 2
    max_upload_files: int = 20
    max_file_bytes: int = 5 * 1024 * 1024
    ui_dir: Path | None = None  # built dashboard; default: the package's webui directory

    @property
    def max_body_bytes(self) -> int:
        return self.max_upload_files * self.max_file_bytes + 1024 * 1024  # + multipart overhead

    def check_bind(self, host: str) -> None:
        if not is_loopback_bind(host) and not self.token:
            raise ConfigError(
                f"refusing to listen on {host} without authentication: set MCPAUDIT_API_TOKEN "
                f"(at least {MIN_TOKEN_LENGTH} characters) or bind to 127.0.0.1"
            )


def parse_scan_roots(raw: str) -> dict[str, Path]:
    roots: dict[str, Path] = {}
    for part in filter(None, (p.strip() for p in raw.split(";"))):
        name, sep, path = part.partition("=")
        name, path = name.strip(), path.strip()
        if not sep or not ROOT_NAME.match(name) or not path:
            raise ConfigError("MCPAUDIT_SCAN_ROOTS must look like name=/absolute/path;other=/path")
        p = Path(path).expanduser()
        if not p.is_absolute():
            raise ConfigError(f"scan root {name!r} must be an absolute path")
        if not p.is_dir():
            raise ConfigError(f"scan root {name!r} is not an existing directory")
        roots[name] = p.resolve()
    return roots


def config_from_env(data_home: Path, environ: Mapping[str, str] | None = None) -> ApiConfig:
    env = os.environ if environ is None else environ
    token = env.get("MCPAUDIT_API_TOKEN") or None
    if token is not None and (len(token) < MIN_TOKEN_LENGTH or any(c.isspace() for c in token)):
        raise ConfigError(
            f"MCPAUDIT_API_TOKEN must be at least {MIN_TOKEN_LENGTH} characters, no spaces"
        )
    extra = tuple(
        h.strip().lower() for h in env.get("MCPAUDIT_ALLOWED_HOSTS", "").split(",") if h.strip()
    )
    for h in extra:
        if "*" in h or "/" in h:
            raise ConfigError("MCPAUDIT_ALLOWED_HOSTS takes exact host names (no wildcards)")
    try:
        concurrent = int(env.get("MCPAUDIT_MAX_CONCURRENT_SCANS", "2"))
    except ValueError:
        raise ConfigError("MCPAUDIT_MAX_CONCURRENT_SCANS must be an integer") from None
    if not 1 <= concurrent <= 16:
        raise ConfigError("MCPAUDIT_MAX_CONCURRENT_SCANS must be between 1 and 16")
    return ApiConfig(
        db_path=Path(env["MCPAUDIT_DB"]).expanduser()
        if env.get("MCPAUDIT_DB")
        else data_home / "mcpaudit.db",
        osv_dir=Path(env["MCPAUDIT_OSV_DIR"]).expanduser()
        if env.get("MCPAUDIT_OSV_DIR")
        else data_home / "osv",
        token=token,
        allowed_hosts=LOOPBACK_HOSTS + extra,
        scan_roots=parse_scan_roots(env.get("MCPAUDIT_SCAN_ROOTS", "")),
        max_concurrent_scans=concurrent,
    )
