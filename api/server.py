"""Dual-mode FastAPI server for local loopback (--mode local) and hosted mode (--mode hosted).

Zero .env auto-loading: reads all secrets and hosted configuration strictly from process env.
"""

from __future__ import annotations

import argparse
import json
import os
from collections.abc import Callable, Iterable
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from api import __version__
from api.auth import ClerkJwksVerifier, SlidingWindowRateLimiter
from api.engine import NON_DIAGNOSTIC_NOTICE, OpsWorkbenchService
from api.routes import build_workbench_router
from api.security import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    DEFAULT_PUBLIC_ORIGIN,
    MAX_BODY_BYTES,
    WorkbenchSecurityMiddleware,
    allowed_hosts_for,
    allowed_origins_for,
    generate_session_token,
    hosted_allowed_hosts,
    hosted_allowed_origins,
    inject_boot_payload,
    is_loopback_host,
)
from api.usage_store import FREEMIUM_MONTHLY_LIMIT

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_WEB_DIST = REPO_ROOT / "web" / "dist"
DEFAULT_WEB_PUBLIC = REPO_ROOT / "web" / "public"
DEFAULT_DATA_DIR = REPO_ROOT / "out" / "workbench_state"

DEFAULT_HOSTED_IP_RPM = 60
DEFAULT_HOSTED_USER_RPM = 30

_SAFE_VALIDATION_LOC_KEYS: frozenset[str] = frozenset(
    {
        "body",
        "query",
        "path",
        "text",
        "fields",
        "phi_fields_requested",
        "known_names",
        "gate",
        "scenario_id",
        "document_text",
        "has_clinician_attestation",
        "has_verified_baa",
        "include_repair_trace",
    }
)

_AUTH_DIALOG_SCRIPT = """(function () {
  var cfgEl = document.getElementById("auth-dialog-config");
  var cfg = {};
  if (cfgEl && cfgEl.textContent) {
    try {
      cfg = JSON.parse(cfgEl.textContent);
    } catch (_err) {
      cfg = {};
    }
  }
  var PUBLISHABLE_KEY = typeof cfg.publishableKey === "string" ? cfg.publishableKey : "";
  var FRONTEND_API = typeof cfg.frontendApiUrl === "string" ? cfg.frontendApiUrl.replace(/\\/+$/, "") : "";
  var statusEl = document.getElementById("auth-status");
  var mountEl = document.getElementById("clerk-mount");
  var delivered = false;

  function setStatus(text) {
    if (statusEl) statusEl.textContent = text;
  }

  function deliverToken(jwt) {
    if (delivered) return;
    if (!jwt || typeof jwt !== "string") {
      setStatus("Sign-in did not return a session credential. Please retry.");
      return;
    }
    delivered = true;
    if (window.opener && typeof window.opener.postMessage === "function") {
      window.opener.postMessage({ type: "chronomirror_auth_token", token: jwt }, window.location.origin);
      setStatus("Signed in. Returning to ChronoMirror Ops...");
      window.setTimeout(function () { window.close(); }, 200);
      return;
    }
    setStatus("Signed in cleanly. Return to the ChronoMirror Ops window.");
  }

  function loadScript(src, attrs, onLoad, onError) {
    var script = document.createElement("script");
    script.async = true;
    script.crossOrigin = "anonymous";
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        script.setAttribute(k, attrs[k]);
      });
    }
    script.src = src;
    script.onload = onLoad;
    script.onerror = onError;
    document.head.appendChild(script);
  }

  function bootClerkCore3() {
    if (!window.Clerk) {
      setStatus("Identity script loaded without Clerk runtime.");
      return;
    }
    var uiCtor = window.__internal_ClerkUICtor;
    var loadOpts = uiCtor ? { ui: { ClerkUI: uiCtor } } : {};
    window.Clerk.load(loadOpts).then(function () {
      if (window.Clerk.session) {
        setStatus("Active session found. Completing sign-in...");
        window.Clerk.session.getToken().then(deliverToken);
        return;
      }
      setStatus("Sign in with your ChronoMirror Ops account below.");
      window.Clerk.mountSignIn(mountEl, {
        routing: "virtual",
        fallbackRedirectUrl: window.location.href,
      });
      window.Clerk.addListener(function (state) {
        if (!delivered && state && state.session) {
          state.session.getToken().then(deliverToken);
        }
      });
    }).catch(function () {
      setStatus("Unable to initialize sign-in right now. Please try again.");
    });
  }

  if (!PUBLISHABLE_KEY || !FRONTEND_API) {
    setStatus("Hosted sign-in is not configured on this instance yet.");
    return;
  }

  var uiSrc = FRONTEND_API + "/npm/@clerk/ui@1/dist/ui.browser.js";
  var jsSrc = FRONTEND_API + "/npm/@clerk/clerk-js@6/dist/clerk.browser.js";
  var onLoadError = function () {
    setStatus("Unable to load the sign-in service. Check network connectivity.");
  };
  loadScript(uiSrc, null, function () {
    loadScript(
      jsSrc,
      { "data-clerk-publishable-key": PUBLISHABLE_KEY },
      bootClerkCore3,
      onLoadError
    );
  }, onLoadError);
})();
"""


def _render_auth_dialog_html(
    *,
    clerk_publishable_key: str,
    clerk_frontend_api_url: str,
) -> str:
    """Render light-mode first-party Clerk Core 3 sign-in dialog without inline executable JS."""
    config_json = json.dumps(
        {
            "publishableKey": clerk_publishable_key,
            "frontendApiUrl": clerk_frontend_api_url.rstrip("/"),
        },
        separators=(",", ":"),
        ensure_ascii=True,
    ).replace("</", "<\\/")
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>ChronoMirror Ops | Sign In</title>
  <style>
    :root {{ color-scheme: light; }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
      background: #f8faf9;
      color: #162127;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }}
    .dialog-card {{
      width: 100%;
      max-width: 420px;
      background: #ffffff;
      border: 1px solid #d9e2e4;
      border-radius: 14px;
      padding: 24px;
      box-shadow: 0 2px 12px rgba(15, 76, 92, 0.06);
    }}
    .brand-row {{
      display: flex;
      align-items: center;
      gap: 10px;
      margin-bottom: 14px;
    }}
    .brand-row h1 {{
      margin: 0;
      font-family: Georgia, "Times New Roman", serif;
      font-size: 20px;
      font-weight: 700;
      color: #162127;
    }}
    p {{
      margin: 8px 0 16px;
      font-size: 13px;
      color: #46555c;
      line-height: 1.5;
    }}
    .status {{
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid #c5dce0;
      background: #ebf4f5;
      color: #0f4c5c;
      font-size: 12.5px;
      margin-bottom: 14px;
    }}
    #clerk-mount {{ margin-top: 12px; }}
  </style>
  <script id="auth-dialog-config" type="application/json">{config_json}</script>
  <script src="/auth/dialog.js" defer></script>
</head>
<body>
  <main class="dialog-card" data-testid="auth-dialog-card">
    <div class="brand-row">
      <img src="/chronomirror-mark.svg" alt="ChronoMirror Ops mark" width="36" height="36" />
      <h1>ChronoMirror Ops</h1>
    </div>
    <p>
      Sign in to your isolated ChronoMirror Ops account to run clinical operations compliance checks.
      Your session credential stays strictly in memory and is never written to browser storage or app cookies.
    </p>
    <div id="auth-status" class="status" data-testid="auth-dialog-status">
      Initializing secure sign-in...
    </div>
    <div id="clerk-mount"></div>
  </main>
</body>
</html>"""


def _sanitize_validation_errors(exc: RequestValidationError) -> list[dict[str, Any]]:
    """Return schema error metadata while stripping raw input payloads and arbitrary extra keys."""
    sanitized: list[dict[str, Any]] = []
    for err in exc.errors():
        safe_loc: list[str | int] = []
        for item in err.get("loc", ()):
            if isinstance(item, int):
                safe_loc.append(item)
            else:
                text = str(item)
                safe_loc.append(text if text in _SAFE_VALIDATION_LOC_KEYS else "[redacted-key]")
        sanitized.append(
            {
                "loc": safe_loc,
                "type": str(err.get("type", "value_error")),
                "msg": str(err.get("msg", "Invalid request field.")),
            }
        )
    return sanitized


def create_app(
    *,
    mode: str = "local",
    deployment_mode: Literal["local", "hosted"] = "local",
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    public_origin: str | None = None,
    data_dir: Path | None = None,
    web_dist: Path | None = None,
    session_token: str | None = None,
    jwt_verifier: ClerkJwksVerifier | None = None,
    clerk_publishable_key: str | None = None,
    clerk_frontend_api_url: str | None = None,
    ip_rate_limit_rpm: int = DEFAULT_HOSTED_IP_RPM,
    user_rate_limit_rpm: int = DEFAULT_HOSTED_USER_RPM,
    require_https_proxy: bool | None = None,
    extra_allowed_hosts: Iterable[str] = (),
    extra_allowed_origins: Iterable[str] = (),
    extra_frame_ancestors: Iterable[str] = (),
    monthly_limit: int = FREEMIUM_MONTHLY_LIMIT,
    clock: Callable[[], datetime] | None = None,
) -> FastAPI:
    """Create configured FastAPI application for either --mode local or --mode hosted."""
    if deployment_mode not in ("local", "hosted"):
        raise ValueError("deployment_mode must be 'local' or 'hosted'")

    resolved_data_dir = data_dir
    if resolved_data_dir is None:
        env_data_dir = os.environ.get("CHRONOMIRROR_OPS_DATA_DIR", "").strip()
        resolved_data_dir = Path(env_data_dir) if env_data_dir else DEFAULT_DATA_DIR

    resolved_public_origin = (
        public_origin
        or os.environ.get("CHRONOMIRROR_PUBLIC_ORIGIN", "").strip()
        or DEFAULT_PUBLIC_ORIGIN
    )

    resolved_pk = (
        clerk_publishable_key
        if clerk_publishable_key is not None
        else os.environ.get("CLERK_PUBLISHABLE_KEY", "").strip()
    )
    resolved_fapi = (
        clerk_frontend_api_url
        if clerk_frontend_api_url is not None
        else os.environ.get("CLERK_FRONTEND_API_URL", "").strip()
    )

    token: str | None = None
    verifier: ClerkJwksVerifier | None = None
    ip_limiter: SlidingWindowRateLimiter | None = None
    user_limiter: SlidingWindowRateLimiter | None = None

    if deployment_mode == "hosted":
        verifier = jwt_verifier or ClerkJwksVerifier.from_env()
        allowed_hosts = hosted_allowed_hosts(resolved_public_origin, extra_allowed_hosts)
        allowed_origins = hosted_allowed_origins(resolved_public_origin, extra_allowed_origins)
        frame_ancestors = [resolved_public_origin, *extra_frame_ancestors]
        ip_limiter = SlidingWindowRateLimiter(max_requests=ip_rate_limit_rpm, window_seconds=60.0)
        user_limiter = SlidingWindowRateLimiter(max_requests=user_rate_limit_rpm, window_seconds=60.0)
        https_proxy_required = True if require_https_proxy is None else require_https_proxy
    else:
        token = session_token or generate_session_token()
        allowed_hosts = allowed_hosts_for(host, port, extra_allowed_hosts)
        allowed_origins = allowed_origins_for(host, port, extra_origins=extra_allowed_origins)
        frame_ancestors = list(extra_frame_ancestors)
        https_proxy_required = False

    service = OpsWorkbenchService(
        data_dir=resolved_data_dir,
        mode=mode,
        monthly_limit=monthly_limit,
        clock=clock,
    )
    app = FastAPI(
        title="ChronoMirror Ops compliance workbench",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.service = service
    app.state.session_token = token
    app.state.deployment_mode = deployment_mode

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={
                "error": "validation_error",
                "detail": "Request payload failed schema validation.",
                "errors": _sanitize_validation_errors(exc),
            },
        )

    app.include_router(build_workbench_router(service))

    dist_dir = web_dist or DEFAULT_WEB_DIST
    assets_dir = dist_dir / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    boot_data = {
        "token": token or "",
        "deploymentMode": deployment_mode,
        "mode": mode,
        "vertical": "healthcare_ops",
        "version": __version__,
        "nonDiagnosticNotice": NON_DIAGNOSTIC_NOTICE,
        "scenarios": service.public_scenarios(),
        "publicOrigin": resolved_public_origin if deployment_mode == "hosted" else "",
        "clerkPublishableKey": resolved_pk if deployment_mode == "hosted" else "",
        "clerkFrontendApiUrl": resolved_fapi if deployment_mode == "hosted" else "",
    }

    @app.get("/health")
    def get_health() -> dict[str, str]:
        return {
            "status": "ok",
            "mode": deployment_mode,
            "version": __version__,
        }

    @app.get("/auth/dialog", response_class=HTMLResponse)
    def serve_auth_dialog() -> HTMLResponse:
        return HTMLResponse(
            content=_render_auth_dialog_html(
                clerk_publishable_key=resolved_pk,
                clerk_frontend_api_url=resolved_fapi,
            )
        )

    @app.get("/auth/dialog.js")
    def serve_auth_dialog_script() -> Response:
        return Response(
            content=_AUTH_DIALOG_SCRIPT,
            media_type="application/javascript; charset=utf-8",
        )

    @app.get("/chronomirror-mark.svg")
    def serve_brand_mark() -> FileResponse:
        for candidate in (
            dist_dir / "chronomirror-mark.svg",
            DEFAULT_WEB_PUBLIC / "chronomirror-mark.svg",
        ):
            if candidate.is_file():
                return FileResponse(path=str(candidate), media_type="image/svg+xml")
        raise HTTPException(status_code=404, detail="Brand mark not found.")

    @app.get("/", response_class=HTMLResponse)
    def serve_index() -> HTMLResponse:
        index_file = dist_dir / "index.html"
        if index_file.is_file():
            html = index_file.read_text(encoding="utf-8")
            return HTMLResponse(content=inject_boot_payload(html, boot_data))
        fallback = (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<title>ChronoMirror Ops | Prior-Auth &amp; Clinical Operations Compliance Check</title>"
            "</head><body><h1>ChronoMirror Ops</h1>"
            "<p>Build web/dist via npm run build to serve the workbench UI.</p>"
            "</body></html>"
        )
        return HTMLResponse(content=inject_boot_payload(fallback, boot_data))

    app.add_middleware(
        WorkbenchSecurityMiddleware,
        deployment_mode=deployment_mode,
        session_token=token,
        jwt_verifier=verifier,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
        clerk_frontend_api_url=resolved_fapi if deployment_mode == "hosted" else "",
        extra_frame_ancestors=frame_ancestors,
        ip_rate_limiter=ip_limiter,
        user_rate_limiter=user_limiter,
        require_https_proxy=https_proxy_required,
        max_body_bytes=MAX_BODY_BYTES,
        route_body_caps={
            "/api/precheck": MAX_BODY_BYTES,
            "/api/evaluate": MAX_BODY_BYTES,
        },
    )
    return app


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="chronomirror-ops-server",
        description="Run the ChronoMirror Ops compliance API and workbench (local or hosted).",
    )
    parser.add_argument(
        "--mode",
        choices=("local", "hosted"),
        default="local",
        help="Deployment mode: 'local' (loopback + session token) or 'hosted' (0.0.0.0 + Clerk JWKS).",
    )
    eval_group = parser.add_mutually_exclusive_group()
    eval_group.add_argument(
        "--local",
        action="store_true",
        help="Use offline local evaluator with signed Schema V5 mock transport.",
    )
    eval_group.add_argument(
        "--keyed",
        action="store_true",
        help="Use live healthcare clinical-ops bundle with process-env RAMEN_API_KEY.",
    )
    parser.add_argument(
        "--host",
        default=None,
        help="Bind host (local defaults to 127.0.0.1; hosted defaults to 0.0.0.0).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Bind port (local defaults to 8791; hosted reads PORT env or 8080).",
    )
    parser.add_argument(
        "--public-origin",
        default=None,
        help="Hosted public HTTPS origin (default: CHRONOMIRROR_PUBLIC_ORIGIN or https://ops.chronomirror.com).",
    )
    parser.add_argument(
        "--allow-frame-ancestor",
        action="append",
        default=[],
        help="Additional CSP frame-ancestor origin.",
    )
    parser.add_argument(
        "--allow-host",
        action="append",
        default=[],
        help="Additional Host allowlist entry (for local hosted smoke checks).",
    )
    parser.add_argument(
        "--allow-origin",
        action="append",
        default=[],
        help="Additional Origin allowlist entry (for local hosted smoke checks).",
    )
    parser.add_argument(
        "--allow-insecure-http-test",
        action="store_true",
        help="Test-only opt-out disabling X-Forwarded-Proto: https requirement in hosted mode.",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Private 0o700 directory for SQLite and JSONL state (default: CHRONOMIRROR_OPS_DATA_DIR or out/workbench_state).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    deployment_mode: Literal["local", "hosted"] = args.mode

    if deployment_mode == "hosted":
        bind_host = args.host or "0.0.0.0"
        env_port = os.environ.get("PORT", "").strip()
        bind_port = args.port if args.port is not None else (int(env_port) if env_port.isdigit() else 8080)
        eval_mode = (
            "local"
            if args.local
            else ("keyed" if (args.keyed or os.environ.get("RAMEN_API_KEY", "").strip()) else "local")
        )
    else:
        bind_host = args.host or DEFAULT_HOST
        bind_port = args.port if args.port is not None else DEFAULT_PORT
        if not is_loopback_host(bind_host):
            raise SystemExit(
                f"Refusing non-loopback bind host {bind_host!r}; local workbench binds strictly to loopback."
            )
        eval_mode = "keyed" if args.keyed else "local"

    app = create_app(
        mode=eval_mode,
        deployment_mode=deployment_mode,
        host=bind_host,
        port=bind_port,
        public_origin=args.public_origin,
        data_dir=args.data_dir,
        require_https_proxy=False if args.allow_insecure_http_test else None,
        extra_allowed_hosts=args.allow_host,
        extra_allowed_origins=args.allow_origin,
        extra_frame_ancestors=args.allow_frame_ancestor,
    )
    print(f"ChronoMirror Ops ({deployment_mode}/{eval_mode}) listening on http://{bind_host}:{bind_port}")
    uvicorn.run(app, host=bind_host, port=bind_port, log_level="info")


if __name__ == "__main__":
    main()
