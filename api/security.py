"""Dual-mode security middleware and owner-only file-permission guards for local and hosted modes."""

from __future__ import annotations

import contextlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
import stat
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from api.auth import AuthError, ClerkJwksVerifier, SlidingWindowRateLimiter

_AUTH_LOGGER = logging.getLogger("chronomirror_ops.auth")

TOKEN_HEADER = "x-workbench-token"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8791
MIN_BODY_BYTES = 4096
MAX_BODY_BYTES = 65536
DEFAULT_PUBLIC_ORIGIN = "https://ops.chronomirror.com"

_SIDECAR_SUFFIXES: tuple[str, ...] = ("-wal", "-shm", "-journal")
_SINGLE_VALUE_SECURITY_HEADERS: frozenset[str] = frozenset(
    {
        "host",
        "origin",
        "authorization",
        "x-forwarded-proto",
        "fly-client-ip",
        "x-workbench-token",
        "content-length",
        "sec-fetch-site",
    }
)
_API_CSP = "default-src 'none'; frame-ancestors 'none'"


def generate_session_token() -> str:
    """Return a high-entropy URL-safe session token for local browser-to-API authentication."""
    return secrets.token_urlsafe(32)


def is_loopback_host(host: str) -> bool:
    """Return True only for loopback bind addresses."""
    normalized = host.strip().lower()
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def _fchmod_no_follow(target: Path, mode: int, *, expect_dir: bool) -> None:
    """Tighten permissions via O_NOFOLLOW + fchmod, rejecting symlinks without modifying targets."""
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise PermissionError(f"Refusing symlink path: {target.name}")
    if expect_dir and not stat.S_ISDIR(st.st_mode):
        raise PermissionError(f"Expected directory at path: {target.name}")
    if not expect_dir and not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"Expected regular file at path: {target.name}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    if expect_dir:
        flags |= getattr(os, "O_DIRECTORY", 0)
    fd = os.open(target, flags)
    try:
        fstat = os.fstat(fd)
        if expect_dir and not stat.S_ISDIR(fstat.st_mode):
            raise PermissionError(f"Expected directory at path: {target.name}")
        if not expect_dir and not stat.S_ISREG(fstat.st_mode):
            raise PermissionError(f"Expected regular file at path: {target.name}")
        with contextlib.suppress(OSError):
            os.fchmod(fd, mode)
    finally:
        os.close(fd)


def reject_symlink_path(path: Path, *, check_sidecars: bool = True) -> None:
    """Raise PermissionError if path or any of its SQLite sidecars is a symbolic link."""
    candidates = [path]
    if check_sidecars:
        candidates.extend(Path(f"{path}{suffix}") for suffix in _SIDECAR_SUFFIXES)
    for candidate in candidates:
        try:
            st = os.lstat(candidate)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode):
            raise PermissionError(f"Refusing symlink path: {candidate.name}")


def ensure_private_dir(path: Path) -> Path:
    """Create directory with 0o700 permissions via O_NOFOLLOW + fchmod, refusing symlinks."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    else:
        if stat.S_ISLNK(st.st_mode):
            raise PermissionError(f"Refusing symlink directory: {path.name}")
        if not stat.S_ISDIR(st.st_mode):
            raise PermissionError(f"Expected directory path: {path.name}")
    _fchmod_no_follow(path, 0o700, expect_dir=True)
    return path


def ensure_private_file(path: Path) -> Path:
    """Tighten permissions on a sensitive SQLite or JSONL file and its sidecars to 0o600 safely."""
    reject_symlink_path(path, check_sidecars=True)
    _fchmod_no_follow(path, 0o600, expect_dir=False)
    for suffix in _SIDECAR_SUFFIXES:
        _fchmod_no_follow(Path(f"{path}{suffix}"), 0o600, expect_dir=False)
    return path


def _normalize_origin(origin: str) -> str:
    parsed = urlparse(origin.strip())
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def allowed_hosts_for(host: str, port: int, extra_hosts: Iterable[str] = ()) -> frozenset[str]:
    """Build exact Host header allowlist for loopback local serving."""
    hosts = {
        "127.0.0.1",
        f"127.0.0.1:{port}",
        "localhost",
        f"localhost:{port}",
        host.strip().lower(),
        f"{host.strip().lower()}:{port}",
    }
    for item in extra_hosts:
        cleaned = item.strip().lower()
        if cleaned:
            hosts.add(cleaned)
    return frozenset(hosts)


def hosted_allowed_hosts(public_origin: str, extra_hosts: Iterable[str] = ()) -> frozenset[str]:
    """Build strict Host allowlist for hosted mode from public origin plus explicit overrides."""
    parsed = urlparse(public_origin.strip())
    hosts: set[str] = set()
    if parsed.netloc:
        hosts.add(parsed.netloc.lower())
    if parsed.hostname:
        hosts.add(parsed.hostname.lower())
    for item in extra_hosts:
        cleaned = item.strip().lower()
        if cleaned:
            hosts.add(cleaned)
    return frozenset(hosts)


def allowed_origins_for(host: str, port: int, extra_origins: Iterable[str] = ()) -> frozenset[str]:
    """Build exact Origin allowlist for loopback local serving (HTTP and HTTPS)."""
    base_hosts = {"127.0.0.1", "localhost", host.strip().lower()}
    origins: set[str] = set()
    for base in base_hosts:
        origins.add(f"http://{base}:{port}")
        origins.add(f"https://{base}:{port}")
        origins.add(f"http://{base}")
        origins.add(f"https://{base}")
    for item in extra_origins:
        cleaned = _normalize_origin(item)
        if cleaned:
            origins.add(cleaned)
    return frozenset(origins)


def hosted_allowed_origins(public_origin: str, extra_origins: Iterable[str] = ()) -> frozenset[str]:
    """Build strict Origin allowlist for hosted mode."""
    origins: set[str] = set()
    norm = _normalize_origin(public_origin)
    if norm:
        origins.add(norm)
    for item in extra_origins:
        n = _normalize_origin(item)
        if n:
            origins.add(n)
    return frozenset(origins)


def _clerk_csp_origins(clerk_frontend_api_url: str) -> list[str]:
    """Derive normalized Clerk Frontend API origin and companion accounts portal origin for CSP."""
    origins: list[str] = []
    norm = _normalize_origin(clerk_frontend_api_url)
    if norm:
        origins.append(norm)
        parsed = urlparse(norm)
        host = (parsed.hostname or "").lower()
        if host.startswith("clerk.") and len(host) > len("clerk."):
            accounts_origin = f"{parsed.scheme.lower()}://accounts.{host[len('clerk.'):]}"
            if accounts_origin not in origins:
                origins.append(accounts_origin)
    return origins


def build_local_csp(extra_frame_ancestors: Iterable[str] = ()) -> str:
    """Build strict local Content-Security-Policy header (zero third-party or inline scripts)."""
    ancestors = ["'self'"]
    for item in extra_frame_ancestors:
        cleaned = item.strip()
        if cleaned and cleaned not in ancestors:
            ancestors.append(cleaned)
    return "; ".join(
        [
            "default-src 'self'",
            "base-uri 'self'",
            "form-action 'self'",
            "object-src 'none'",
            "script-src 'self'",
            "style-src 'self' 'unsafe-inline'",
            "connect-src 'self'",
            "img-src 'self' data: blob:",
            "font-src 'self' data:",
            "frame-ancestors " + " ".join(ancestors),
        ]
    )


def build_hosted_csp(
    *,
    clerk_frontend_api_url: str = "",
    extra_frame_ancestors: Iterable[str] = (),
) -> str:
    """Build strict production CSP permitting isolated Clerk Core 3 flows without script unsafe-inline."""
    clerk_origins = _clerk_csp_origins(clerk_frontend_api_url)
    clerk_suffix = (" " + " ".join(clerk_origins)) if clerk_origins else ""
    ancestors = ["'self'"]
    for item in extra_frame_ancestors:
        cleaned = item.strip()
        if cleaned and cleaned not in ancestors:
            ancestors.append(cleaned)
    directives = [
        "default-src 'self'",
        "base-uri 'self'",
        "form-action 'self'",
        "object-src 'none'",
        (
            "script-src 'self'"
            f"{clerk_suffix} https://*.clerk.accounts.dev https://*.clerk.com"
            " https://*.protect.clerk.com https://challenges.cloudflare.com"
        ),
        (
            "style-src 'self' 'unsafe-inline'"
            f"{clerk_suffix} https://*.clerk.accounts.dev https://*.clerk.com"
        ),
        (
            "connect-src 'self'"
            f"{clerk_suffix} https://*.clerk.accounts.dev https://*.clerk.com"
            " https://clerk-telemetry.com https://*.protect.clerk.com:* https://challenges.cloudflare.com"
        ),
        (
            "img-src 'self' data: blob: https://img.clerk.com"
            f"{clerk_suffix} https://*.clerk.accounts.dev https://*.clerk.com"
        ),
        (
            "font-src 'self' data:"
            f"{clerk_suffix} https://*.clerk.accounts.dev https://*.clerk.com"
        ),
        "worker-src 'self' blob:",
        (
            "frame-src 'self'"
            f"{clerk_suffix} https://*.clerk.accounts.dev https://*.clerk.com"
            " https://*.protect.clerk.com https://challenges.cloudflare.com"
        ),
        "frame-ancestors " + " ".join(ancestors),
    ]
    return "; ".join(directives)


def inject_boot_payload(html: str, boot_data: Mapping[str, Any]) -> str:
    """Inject boot metadata safely as non-executable application/json (no script unsafe-inline)."""
    serialized = json.dumps(boot_data, separators=(",", ":"), ensure_ascii=True)
    safe_json = serialized.replace("</", "<\\/")
    script_tag = f'<script id="workbench-boot" type="application/json">{safe_json}</script>'
    marker = "</head>"
    if marker in html:
        return html.replace(marker, f"  {script_tag}\n{marker}", 1)
    return f"{script_tag}\n{html}"


def _parse_headers(scope: Scope) -> tuple[dict[str, str], str | None]:
    """Parse HTTP headers, rejecting duplicate single-value security headers."""
    grouped: dict[str, list[str]] = {}
    for raw_k, raw_v in scope.get("headers", []):
        key = raw_k.decode("latin-1").lower()
        val = raw_v.decode("latin-1")
        grouped.setdefault(key, []).append(val)

    for sec_key in _SINGLE_VALUE_SECURITY_HEADERS:
        if len(grouped.get(sec_key, ())) > 1:
            return {}, sec_key

    collapsed: dict[str, str] = {}
    for key, values in grouped.items():
        if key == "x-forwarded-for":
            collapsed[key] = ", ".join(values)
        else:
            collapsed[key] = values[-1]
    return collapsed, None


def _extract_client_ip(scope: Scope, headers: Mapping[str, str], *, trust_proxy: bool) -> str:
    """Extract client IP using authoritative Fly-Client-IP or rightmost trusted proxy XFF hop."""
    if trust_proxy:
        fly_ip = headers.get("fly-client-ip", "").strip()
        if fly_ip:
            return fly_ip
        xff = headers.get("x-forwarded-for", "").strip()
        if xff:
            hops = [part.strip() for part in xff.split(",") if part.strip()]
            if hops:
                return hops[-1]
    client = scope.get("client")
    if client and isinstance(client, (tuple, list)) and client[0]:
        return str(client[0])
    return "unknown"


class WorkbenchSecurityMiddleware:
    """ASGI guard enforcing Host, Origin, CSP, dual-mode auth, rate limits, and 64 KB body caps."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        deployment_mode: Literal["local", "hosted"] = "local",
        session_token: str | None = None,
        jwt_verifier: ClerkJwksVerifier | None = None,
        allowed_hosts: frozenset[str],
        allowed_origins: frozenset[str],
        clerk_frontend_api_url: str = "",
        extra_frame_ancestors: Iterable[str] = (),
        ip_rate_limiter: SlidingWindowRateLimiter | None = None,
        user_rate_limiter: SlidingWindowRateLimiter | None = None,
        require_https_proxy: bool = False,
        max_body_bytes: int = MAX_BODY_BYTES,
        route_body_caps: Mapping[str, int] | None = None,
    ) -> None:
        if deployment_mode == "local" and not session_token:
            raise ValueError("session_token must be non-empty in local mode")
        if deployment_mode == "hosted" and jwt_verifier is None:
            raise ValueError("jwt_verifier must be configured in hosted mode")
        if max_body_bytes < MIN_BODY_BYTES or max_body_bytes > MAX_BODY_BYTES:
            raise ValueError(f"max_body_bytes must be between {MIN_BODY_BYTES} and {MAX_BODY_BYTES}")
        self.app = app
        self.deployment_mode = deployment_mode
        self.session_token = session_token or ""
        self.jwt_verifier = jwt_verifier
        self.allowed_hosts = allowed_hosts
        self.allowed_origins = allowed_origins
        self.csp_header = (
            build_hosted_csp(
                clerk_frontend_api_url=clerk_frontend_api_url,
                extra_frame_ancestors=extra_frame_ancestors,
            )
            if deployment_mode == "hosted"
            else build_local_csp(extra_frame_ancestors)
        )
        self.ip_rate_limiter = ip_rate_limiter
        self.user_rate_limiter = user_rate_limiter
        self.require_https_proxy = require_https_proxy
        self.max_body_bytes = max_body_bytes
        self.route_body_caps = dict(route_body_caps or {})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path: str = scope.get("path", "")
        method: str = scope.get("method", "GET").upper()

        if path == "/health" and method in {"GET", "HEAD"}:
            await self._call_with_security_headers(scope, receive, send, is_api=True)
            return

        headers, duplicate_header = _parse_headers(scope)
        if duplicate_header is not None:
            status = 403 if duplicate_header in {"host", "origin"} else 400
            code = (
                "invalid_host"
                if duplicate_header == "host"
                else ("invalid_origin" if duplicate_header == "origin" else "duplicate_header")
            )
            await self._reject(send, status, code, "Duplicate security header is not allowed.")
            return

        host_header = headers.get("host", "").strip().lower()
        if host_header not in self.allowed_hosts:
            await self._reject(send, 403, "invalid_host", "Request Host header is not allowed.")
            return

        is_api = path.startswith("/api/")

        if self.deployment_mode == "hosted" and is_api and self.require_https_proxy:
            forwarded_proto = headers.get("x-forwarded-proto", "").strip().lower()
            if forwarded_proto != "https":
                await self._reject(
                    send,
                    403,
                    "https_required",
                    "Hosted API requests must arrive over HTTPS.",
                )
                return

        origin_header = headers.get("origin", "").strip()
        normalized_origin = _normalize_origin(origin_header) if origin_header else ""
        if origin_header and normalized_origin not in self.allowed_origins:
            await self._reject(send, 403, "invalid_origin", "Request Origin header is not allowed.")
            return

        sec_fetch_site = headers.get("sec-fetch-site", "").strip().lower()
        scope.setdefault("state", {})

        if is_api:
            if self.deployment_mode == "hosted":
                if self.ip_rate_limiter is not None:
                    client_ip = _extract_client_ip(scope, headers, trust_proxy=True)
                    ok_ip, retry_after = self.ip_rate_limiter.check(f"ip:{client_ip}")
                    if not ok_ip:
                        await self._reject(
                            send,
                            429,
                            "rate_limit_exceeded",
                            "Too many requests from this IP address. Please retry shortly.",
                            extra_headers={"Retry-After": str(retry_after)},
                        )
                        return

                assert self.jwt_verifier is not None
                try:
                    identity = self.jwt_verifier.verify_bearer_header(headers.get("authorization"))
                except AuthError as exc:
                    _AUTH_LOGGER.warning(
                        "hosted_auth_rejected method=%s path=%s reason=%s",
                        method,
                        path,
                        exc.reason_code,
                    )
                    await self._reject(
                        send,
                        401,
                        "unauthorized",
                        str(exc),
                        extra_headers={"WWW-Authenticate": 'Bearer realm="chronomirror-ops"'},
                    )
                    return

                if sec_fetch_site == "cross-site" and method not in {"GET", "HEAD"}:
                    if normalized_origin not in self.allowed_origins:
                        await self._reject(
                            send,
                            403,
                            "cross_site_blocked",
                            "Cross-site mutating API requests require an allowed Origin.",
                        )
                        return

                if self.user_rate_limiter is not None:
                    ok_user, retry_after = self.user_rate_limiter.check(f"user:{identity.user_digest}")
                    if not ok_user:
                        await self._reject(
                            send,
                            429,
                            "rate_limit_exceeded",
                            "Per-user rate limit reached. Please wait before retrying.",
                            extra_headers={"Retry-After": str(retry_after)},
                        )
                        return

                scope["state"]["user_digest"] = identity.user_digest
            else:
                provided_token = headers.get(TOKEN_HEADER, "")
                token_valid = bool(provided_token) and hmac.compare_digest(
                    provided_token, self.session_token
                )
                if sec_fetch_site == "cross-site":
                    if not token_valid:
                        await self._reject(
                            send,
                            403,
                            "cross_site_blocked",
                            "Cross-site API access requires a valid session token.",
                        )
                        return
                    if method not in {"GET", "HEAD"} and normalized_origin not in self.allowed_origins:
                        await self._reject(
                            send,
                            403,
                            "cross_site_blocked",
                            "Cross-site mutating API requests require an exact loopback Origin.",
                        )
                        return
                elif not token_valid:
                    await self._reject(
                        send,
                        401,
                        "invalid_token",
                        "Missing or invalid X-Workbench-Token header.",
                    )
                    return
                scope["state"]["user_digest"] = "local"

        body_cap = min(self.route_body_caps.get(path, self.max_body_bytes), self.max_body_bytes)
        content_length = headers.get("content-length")
        if content_length is not None:
            try:
                declared = int(content_length)
            except ValueError:
                await self._reject(send, 400, "invalid_content_length", "Invalid Content-Length header.")
                return
            if declared < 0 or declared > body_cap:
                await self._reject(
                    send,
                    413,
                    "payload_too_large",
                    f"Request body exceeds the {body_cap}-byte limit.",
                )
                return

        if method in {"POST", "PUT", "PATCH"}:
            chunks: list[bytes] = []
            total = 0
            more_body = True
            while more_body:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                body = message.get("body", b"")
                total += len(body)
                if total > body_cap:
                    await self._reject(
                        send,
                        413,
                        "payload_too_large",
                        f"Request body exceeds the {body_cap}-byte limit.",
                    )
                    return
                if body:
                    chunks.append(body)
                more_body = bool(message.get("more_body", False))

            buffered = b"".join(chunks)
            consumed = False

            async def replay_receive() -> Message:
                nonlocal consumed
                if not consumed:
                    consumed = True
                    return {"type": "http.request", "body": buffered, "more_body": False}
                return {"type": "http.disconnect"}

            await self._call_with_security_headers(scope, replay_receive, send, is_api=is_api)
            return

        await self._call_with_security_headers(scope, receive, send, is_api=is_api)

    async def _call_with_security_headers(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
        *,
        is_api: bool,
    ) -> None:
        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                raw_headers = list(message.get("headers", []))
                raw_headers.extend(
                    [
                        (b"x-content-type-options", b"nosniff"),
                        (b"referrer-policy", b"no-referrer"),
                        (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
                        (b"x-frame-options", b"SAMEORIGIN"),
                        (b"cache-control", b"no-store" if is_api else b"no-cache"),
                        (
                            b"content-security-policy",
                            (_API_CSP if is_api else self.csp_header).encode("latin-1"),
                        ),
                    ]
                )
                if self.deployment_mode == "hosted":
                    raw_headers.append(
                        (b"strict-transport-security", b"max-age=31536000; includeSubDomains")
                    )
                message = {**message, "headers": raw_headers}
            await send(message)

        await self.app(scope, receive, send_wrapper)

    async def _reject(
        self,
        send: Send,
        status_code: int,
        code: str,
        detail: str,
        *,
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        resp_headers = {
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            "X-Frame-Options": "SAMEORIGIN",
            "Content-Security-Policy": _API_CSP,
            "Cache-Control": "no-store",
        }
        if self.deployment_mode == "hosted":
            resp_headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if extra_headers:
            resp_headers.update(extra_headers)
        response = JSONResponse(
            status_code=status_code,
            content={"error": code, "detail": detail},
            headers=resp_headers,
        )
        await response(scope={"type": "http"}, receive=self._empty_receive, send=send)

    @staticmethod
    async def _empty_receive() -> Message:
        return {"type": "http.disconnect"}
