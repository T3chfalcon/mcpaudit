"""Explicit, operator-triggered download of OSV ecosystem exports.

Source (documented in the osv.dev repository, docs/data.md):
    https://storage.googleapis.com/osv-vulnerabilities/<ECOSYSTEM>/all.zip

Hardening:
  * fixed HTTPS URLs on one host; the URL is never taken from input,
  * certificate verification on (default SSL context), redirects refused,
  * no proxy settings from the environment unless the operator opts in,
  * connect/read timeout and a hard size cap, streamed to a 0600 temp file,
  * the archive is parsed by the same bomb-resistant importer as `db import`.

Residual risk (THREAT_MODEL T-12): OSV publishes no checksum or signature for
these archives, so integrity relies on HTTPS alone.

This is the only module in the engine packages allowed to open network
connections, and it is only reached from the `mcpaudit db download` command.
"""

from __future__ import annotations

import os
import ssl
import tempfile
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Protocol
from urllib.parse import urlsplit

from mcpaudit.core.fsutil import make_private_dirs
from mcpaudit.vulndb.store import ECOSYSTEMS, VulnDbError

OSV_HOST = "storage.googleapis.com"
OSV_BASE = f"https://{OSV_HOST}/osv-vulnerabilities"
MAX_DOWNLOAD_BYTES = 2 * 1024 * 1024 * 1024
TIMEOUT_SECONDS = 60
CHUNK = 1024 * 1024


def export_url(ecosystem: str) -> str:
    if ecosystem not in ECOSYSTEMS:
        raise VulnDbError(f"unsupported ecosystem {ecosystem!r}")
    return f"{OSV_BASE}/{ECOSYSTEMS[ecosystem]}/all.zip"


class _Response(Protocol):
    status: int

    def read(self, n: int = -1) -> bytes: ...

    def getheader(self, name: str, default: str | None = None) -> str | None: ...

    def geturl(self) -> str: ...

    def close(self) -> None: ...


Opener = Callable[[str, float], _Response]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        raise VulnDbError("download refused: the server answered with a redirect")


def default_opener(use_env_proxy: bool = False) -> Opener:
    context = ssl.create_default_context()
    handlers: list[urllib.request.BaseHandler] = [
        urllib.request.HTTPSHandler(context=context),
        _NoRedirect(),
    ]
    if not use_env_proxy:
        handlers.append(urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)

    def open_url(url: str, timeout: float) -> _Response:
        request = urllib.request.Request(url, headers={"User-Agent": "mcpaudit-db-download"})  # noqa: S310
        return opener.open(request, timeout=timeout)  # type: ignore[no-any-return]  # nosec B310

    return open_url


@dataclass(frozen=True)
class Downloaded:
    ecosystem: str
    path: Path
    size: int
    last_modified: str | None


def download_export(
    ecosystem: str,
    dest_dir: Path,
    *,
    opener: Opener | None = None,
    max_bytes: int = MAX_DOWNLOAD_BYTES,
    timeout: float = TIMEOUT_SECONDS,
    on_progress: Callable[[int], None] | None = None,
) -> Downloaded:
    url = export_url(ecosystem)
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname != OSV_HOST:  # defence in depth
        raise VulnDbError("refusing to download from an unexpected location")
    open_url = opener or default_opener()
    try:
        response = open_url(url, timeout)
    except VulnDbError:
        raise
    except OSError as exc:  # URLError, TimeoutError, SSL errors
        raise VulnDbError(f"download failed ({type(exc).__name__})") from None
    try:
        final = urlsplit(response.geturl())
        if final.scheme != "https" or final.hostname != OSV_HOST:
            raise VulnDbError("download refused: response came from an unexpected location")
        if response.status != 200:
            raise VulnDbError(f"download failed: HTTP {response.status}")
        declared = response.getheader("Content-Length")
        if declared and declared.isdigit() and int(declared) > max_bytes:
            raise VulnDbError("download refused: archive is larger than the size limit")
        make_private_dirs(dest_dir)
        fd, tmp_name = tempfile.mkstemp(prefix=f"osv-{ecosystem}-", suffix=".zip", dir=dest_dir)
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as fh:
                size = _copy_capped(response, fh, max_bytes, on_progress)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        return Downloaded(ecosystem, tmp, size, response.getheader("Last-Modified"))
    finally:
        response.close()


def _copy_capped(
    response: _Response, out: BinaryIO, max_bytes: int, on_progress: Callable[[int], None] | None
) -> int:
    total = 0
    while True:
        try:
            chunk = response.read(CHUNK)
        except OSError as exc:
            raise VulnDbError(f"download interrupted ({type(exc).__name__})") from None
        if not chunk:
            return total
        total += len(chunk)
        if total > max_bytes:
            raise VulnDbError("download aborted: archive exceeded the size limit")
        out.write(chunk)
        if on_progress is not None:
            on_progress(total)
