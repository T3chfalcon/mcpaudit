"""HTTP security controls for the local API (THREAT_MODEL T-11).

* Host allow-list (Starlette TrustedHostMiddleware) against DNS rebinding.
* Request body cap enforced while streaming, not only from Content-Length.
* Bearer token (constant-time compare) when configured; mandatory off-loopback.
* CSRF: state-changing requests need the X-MCPAudit-Request header (a custom header
  forces a CORS preflight, and no CORS is ever granted) and, if an Origin header is
  present, an Origin whose host is on the allow-list.
* Security headers on every response; no caching of API data.
"""

from __future__ import annotations

import hmac
from collections.abc import Iterable
from urllib.parse import urlsplit

from starlette.types import ASGIApp, Message, Receive, Scope, Send

CSRF_HEADER = b"x-mcpaudit-request"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
PUBLIC_PATHS = frozenset({"/api/v1/health"})
SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-frame-options", b"DENY"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cache-control", b"no-store"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
)
API_CSP = b"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
# Dashboard pages: only same-origin scripts/styles/fetches, no inline code, no framing.
UI_CSP = (
    b"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    b"font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; "
    b"form-action 'none'; frame-ancestors 'none'"
)


async def _send_json(send: Send, status: int, body: bytes) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
                *SECURITY_HEADERS,
                (b"content-security-policy", API_CSP),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


def _header(scope: Scope, name: bytes) -> bytes | None:
    for key, value in scope.get("headers", []):
        if key == name:
            return bytes(value)
    return None


class BodyLimitMiddleware:
    """Reject bodies over `limit` bytes, whether announced (Content-Length) or streamed."""

    def __init__(self, app: ASGIApp, limit: int) -> None:
        self.app = app
        self.limit = limit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = _header(scope, b"content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > self.limit):
            await _send_json(send, 413, b'{"detail":"request body too large"}')
            return
        received = 0
        started = False

        class TooLarge(Exception):
            pass

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.limit:
                    raise TooLarge
            return message

        async def tracking_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except TooLarge:
            if not started:
                await _send_json(send, 413, b'{"detail":"request body too large"}')


def needs_token(path: str) -> bool:
    """The token protects the API. The dashboard's static files hold no data and must load
    without it so the page can ask for the token. Matching is deliberately broad (any case,
    leading slashes collapsed) so no spelling of an API path escapes the check."""
    if path in PUBLIC_PATHS:
        return False
    return path.lstrip("/").lower().startswith("api")


class GuardMiddleware:
    """Authentication, CSRF/Origin checks and security headers."""

    def __init__(self, app: ASGIApp, token: str | None, allowed_hosts: Iterable[str]) -> None:
        self.app = app
        self.token = token.encode() if token else None
        self.allowed = {h.strip("[]").lower() for h in allowed_hosts}

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        method = scope["method"]
        path = scope["path"]
        if method not in SAFE_METHODS:
            if _header(scope, CSRF_HEADER) != b"1":
                await _send_json(send, 403, b'{"detail":"missing X-MCPAudit-Request header"}')
                return
            origin = _header(scope, b"origin")
            if origin is not None and not self._origin_ok(origin):
                await _send_json(send, 403, b'{"detail":"cross-origin request refused"}')
                return
        if self.token is not None and needs_token(path):
            auth = _header(scope, b"authorization") or b""
            scheme, _, supplied = auth.partition(b" ")
            if scheme.lower() != b"bearer" or not hmac.compare_digest(supplied.strip(), self.token):
                await _send_json(send, 401, b'{"detail":"authentication required"}')
                return

        async def with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                present = {k.lower() for k, _ in headers}
                headers += [(k, v) for k, v in SECURITY_HEADERS if k not in present]
                if b"content-security-policy" not in present:
                    csp = API_CSP if path.startswith("/api/") else UI_CSP
                    headers.append((b"content-security-policy", csp))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, with_headers)

    def _origin_ok(self, origin: bytes) -> bool:
        try:
            host = urlsplit(origin.decode("ascii")).hostname
        except (UnicodeDecodeError, ValueError):
            return False
        return host is not None and host.lower() in self.allowed
