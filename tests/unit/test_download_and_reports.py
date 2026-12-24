from __future__ import annotations

import io
from pathlib import Path

import pytest

from mcpaudit.vulndb import download
from mcpaudit.vulndb.store import VulnDbError

URL = "https://storage.googleapis.com/osv-vulnerabilities/npm/all.zip"


class Resp:
    def __init__(
        self,
        body: bytes = b"zipdata",
        url: str = URL,
        status: int = 200,
        headers: dict[str, str] | None = None,
        fail_after: int | None = None,
    ) -> None:
        self.buf = io.BytesIO(body)
        self.status = status
        self.url = url
        self.headers = headers or {}
        self.fail_after = fail_after
        self.closed = False

    def read(self, n: int = -1) -> bytes:
        if self.fail_after is not None and self.buf.tell() >= self.fail_after:
            raise TimeoutError
        return self.buf.read(n)

    def getheader(self, name: str, default: str | None = None) -> str | None:
        return self.headers.get(name, default)

    def geturl(self) -> str:
        return self.url

    def close(self) -> None:
        self.closed = True


def opener_for(resp: Resp):  # type: ignore[no-untyped-def]
    return lambda url, timeout: resp


def test_export_urls_are_fixed() -> None:
    assert download.export_url("npm") == URL
    assert download.export_url("pypi").endswith("/osv-vulnerabilities/PyPI/all.zip")
    with pytest.raises(VulnDbError):
        download.export_url("../../x")


def test_successful_download_is_private(tmp_path: Path) -> None:
    resp = Resp(b"x" * 5000, headers={"Last-Modified": "Mon"})
    got = download.download_export("npm", tmp_path, opener=opener_for(resp))
    assert got.size == 5000 and got.path.read_bytes() == b"x" * 5000
    assert got.path.stat().st_mode & 0o077 == 0
    assert got.last_modified == "Mon" and resp.closed


@pytest.mark.parametrize(
    ("resp", "message"),
    [
        (Resp(url="https://evil.example/all.zip"), "unexpected location"),
        (Resp(url="http://storage.googleapis.com/x"), "unexpected location"),
        (Resp(status=404), "HTTP 404"),
        (Resp(headers={"Content-Length": "999999"}), "larger than the size limit"),
        (Resp(b"y" * 2000), "exceeded the size limit"),
        (Resp(b"z" * 500, fail_after=10), "interrupted"),
    ],
)
def test_download_refusals_leave_no_files(tmp_path: Path, resp: Resp, message: str) -> None:
    with pytest.raises(VulnDbError, match=message):
        download.download_export("npm", tmp_path, opener=opener_for(resp), max_bytes=1000)
    assert list(tmp_path.glob("*.zip")) == []


def test_connection_errors_are_wrapped(tmp_path: Path) -> None:
    def boom(url: str, timeout: float) -> Resp:
        raise ConnectionRefusedError

    with pytest.raises(VulnDbError, match="download failed"):
        download.download_export("npm", tmp_path, opener=boom)


def test_redirect_handler_refuses() -> None:
    with pytest.raises(VulnDbError, match="redirect"):
        download._NoRedirect().redirect_request()


def test_default_opener_builds_without_network() -> None:
    assert callable(download.default_opener())


def test_markdown_code_fence_outgrows_backticks() -> None:
    from mcpaudit.reporting.markdown_report import code_block, md

    block = code_block("a ```` b")
    assert block.startswith("`````text") and block.endswith("`````")
    assert md("<script>") == "&lt;script&gt;"
    assert md("[x](y)") == "\\[x\\]\\(y\\)"
