"""Dual-mode security middleware, mocked RS256 JWKS auth, 30s leeway, and zero .env tests."""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi.testclient import TestClient

from api.auth import ClerkJwksVerifier, sha256_user_digest
from api.local_eval import build_keyed_client
from api.server import create_app, main


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_to_b64url(val: int) -> str:
    length = max(1, (val.bit_length() + 7) // 8)
    return _b64url(val.to_bytes(length, "big"))


class _MockRsaIdp:
    def __init__(self, *, issuer: str = "https://clerk.ops.chronomirror.com", kid: str = "kid-ops-1") -> None:
        self.issuer = issuer
        self.kid = kid
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub_nums = self.private_key.public_key().public_numbers()
        self.jwks = {
            "keys": [
                {
                    "kty": "RSA",
                    "kid": kid,
                    "use": "sig",
                    "alg": "RS256",
                    "n": _int_to_b64url(pub_nums.n),
                    "e": _int_to_b64url(pub_nums.e),
                }
            ]
        }

    def transport(self) -> httpx.MockTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/.well-known/jwks.json":
                return httpx.Response(200, json=self.jwks)
            return httpx.Response(404, json={"error": "not_found"})

        return httpx.MockTransport(handler)

    def sign(
        self,
        *,
        sub: str,
        iss: str | None = None,
        aud: str | None = None,
        exp_offset: int = 300,
        iat_offset: int = -5,
        nbf_offset: int | None = None,
        alg: str = "RS256",
        kid: str | None = None,
        now_epoch: float | None = None,
        tamper_sig: bool = False,
    ) -> str:
        now = int(now_epoch if now_epoch is not None else time.time())
        header = {"alg": alg, "typ": "JWT", "kid": kid or self.kid}
        payload: dict[str, object] = {
            "sub": sub,
            "iss": iss if iss is not None else self.issuer,
            "iat": now + iat_offset,
            "exp": now + exp_offset,
        }
        if aud is not None:
            payload["aud"] = aud
        if nbf_offset is not None:
            payload["nbf"] = now + nbf_offset
        head_b64 = _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        body_b64 = _b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{head_b64}.{body_b64}".encode("ascii")
        sig = self.private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        if tamper_sig:
            sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
        return f"{head_b64}.{body_b64}.{_b64url(sig)}"


def test_local_security_guards_host_origin_token_body_cap_and_csp(tmp_path: Path) -> None:
    app = create_app(
        mode="local",
        deployment_mode="local",
        host="127.0.0.1",
        port=8791,
        data_dir=tmp_path / "sec_local",
    )
    client = TestClient(app, base_url="http://127.0.0.1:8791")
    token = app.state.session_token
    try:
        # Bad Host -> 403
        bad_host = client.get("/api/usage", headers={"Host": "evil.example", "X-Workbench-Token": token})
        assert bad_host.status_code == 403

        # Bad Origin -> 403
        bad_origin = client.post(
            "/api/precheck",
            headers={
                "Host": "127.0.0.1:8791",
                "Origin": "https://evil.example",
                "X-Workbench-Token": token,
            },
            json={"text": "test"},
        )
        assert bad_origin.status_code == 403

        # Missing / wrong session token -> 401
        no_tok = client.get("/api/usage", headers={"Host": "127.0.0.1:8791"})
        assert no_tok.status_code == 401
        wrong_tok = client.get(
            "/api/usage",
            headers={"Host": "127.0.0.1:8791", "X-Workbench-Token": "wrong-token"},
        )
        assert wrong_tok.status_code == 401

        # Cross-site fetch without token -> 403
        cross_site = client.get(
            "/api/usage",
            headers={"Host": "127.0.0.1:8791", "Sec-Fetch-Site": "cross-site"},
        )
        assert cross_site.status_code == 403

        # Body > 64 KB -> 413
        oversized = client.post(
            "/api/precheck",
            headers={
                "Host": "127.0.0.1:8791",
                "Origin": "http://127.0.0.1:8791",
                "X-Workbench-Token": token,
            },
            content=b'{"text":"' + (b"a" * 70000) + b'"}',
        )
        assert oversized.status_code == 413

        # Local HTML CSP must NOT include Clerk domains
        home = client.get("/", headers={"Host": "127.0.0.1:8791"})
        assert home.status_code == 200
        csp = home.headers.get("content-security-policy", "")
        assert "clerk" not in csp.lower()
        assert home.headers.get("x-content-type-options") == "nosniff"
        assert home.headers.get("referrer-policy") == "no-referrer"
    finally:
        app.state.service.close()


def test_local_mode_refuses_non_loopback_host() -> None:
    with pytest.raises(SystemExit, match="loopback"):
        main(["--mode", "local", "--host", "0.0.0.0"])


def test_zero_dotenv_autoload(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Write a decoy .env file in CWD and confirm neither Clerk nor RAMEN_API_KEY loads it.
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text(
        "RAMEN_API_KEY=decoy_key_should_never_load\n"
        "CLERK_JWKS_URL=https://decoy.example/.well-known/jwks.json\n"
        "CLERK_ISSUER=https://decoy.example\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("RAMEN_API_KEY", raising=False)
    monkeypatch.delenv("CLERK_JWKS_URL", raising=False)
    monkeypatch.delenv("CLERK_ISSUER", raising=False)

    with pytest.raises(RuntimeError, match="RAMEN_API_KEY"):
        build_keyed_client()

    with pytest.raises(RuntimeError, match="CLERK_JWKS_URL"):
        ClerkJwksVerifier.from_env()


def test_hosted_rs256_jwks_leeway_csp_quota_and_isolation(tmp_path: Path) -> None:
    idp = _MockRsaIdp()
    fixed_now = [1_800_000_000.0]
    verifier = ClerkJwksVerifier(
        jwks_url="https://clerk.ops.chronomirror.com/.well-known/jwks.json",
        issuer="https://clerk.ops.chronomirror.com",
        leeway_seconds=30.0,
        clock=lambda: fixed_now[0],
        transport=idp.transport(),
    )
    data_dir = tmp_path / "hosted_state"
    app = create_app(
        mode="local",
        deployment_mode="hosted",
        public_origin="https://ops.chronomirror.com",
        data_dir=data_dir,
        jwt_verifier=verifier,
        clerk_publishable_key="pk_test_chronomirror_ops",
        clerk_frontend_api_url="https://clerk.ops.chronomirror.com",
        ip_rate_limit_rpm=200,
        user_rate_limit_rpm=100,
        monthly_limit=2,
    )
    client = TestClient(app, base_url="https://ops.chronomirror.com")
    base_headers = {
        "Host": "ops.chronomirror.com",
        "Origin": "https://ops.chronomirror.com",
        "X-Forwarded-Proto": "https",
    }
    try:
        # Public health check works without auth or Host match
        health = client.get("/health", headers={"Host": "internal-probe"})
        assert health.status_code == 200
        assert health.json()["mode"] == "hosted"

        # Hosted CSP dynamically permits Clerk Core 3 FAPI & companion accounts portal
        home = client.get("/", headers={"Host": "ops.chronomirror.com"})
        assert home.status_code == 200
        csp = home.headers["content-security-policy"]
        assert "https://clerk.ops.chronomirror.com" in csp
        assert "https://accounts.ops.chronomirror.com" in csp
        assert "strict-transport-security" in home.headers

        # Unauthenticated /api/usage -> 401
        unauth = client.get("/api/usage", headers=base_headers)
        assert unauth.status_code == 401
        assert "Bearer" in unauth.headers.get("www-authenticate", "")

        # X-Forwarded-Proto: http -> 403
        jwt_a = idp.sign(sub="user_alpha_secret_id", now_epoch=fixed_now[0])
        bad_proto = client.get(
            "/api/usage",
            headers={**base_headers, "X-Forwarded-Proto": "http", "Authorization": f"Bearer {jwt_a}"},
        )
        assert bad_proto.status_code == 403

        # Valid JWT -> 200
        ok = client.get("/api/usage", headers={**base_headers, "Authorization": f"Bearer {jwt_a}"})
        assert ok.status_code == 200
        assert ok.json()["limit"] == 2

        # 30s clock-skew leeway: 15s expired and 15s future nbf/iat are accepted; 45s expired is 401
        jwt_within_leeway = idp.sign(sub="user_leeway", exp_offset=-15, iat_offset=15, nbf_offset=15, now_epoch=fixed_now[0])
        assert client.get(
            "/api/usage",
            headers={**base_headers, "Authorization": f"Bearer {jwt_within_leeway}"},
        ).status_code == 200

        jwt_past_leeway = idp.sign(sub="user_expired", exp_offset=-45, now_epoch=fixed_now[0])
        assert client.get(
            "/api/usage",
            headers={**base_headers, "Authorization": f"Bearer {jwt_past_leeway}"},
        ).status_code == 401

        # Wrong issuer, tampered signature, unsupported alg, unknown kid -> 401
        for bad_jwt in (
            idp.sign(sub="u", iss="https://other.issuer.example", now_epoch=fixed_now[0]),
            idp.sign(sub="u", tamper_sig=True, now_epoch=fixed_now[0]),
            idp.sign(sub="u", alg="HS256", now_epoch=fixed_now[0]),
            idp.sign(sub="u", kid="unknown-kid", now_epoch=fixed_now[0]),
        ):
            assert client.get(
                "/api/usage",
                headers={**base_headers, "Authorization": f"Bearer {bad_jwt}"},
            ).status_code == 401

        # Per-user SHA-256(sub) quota & audit isolation
        for _ in range(2):
            res = client.post(
                "/api/evaluate",
                headers={**base_headers, "Authorization": f"Bearer {jwt_a}"},
                json={"scenario_id": "pa_clinician_signed_review"},
            )
            assert res.status_code == 200
        assert client.post(
            "/api/evaluate",
            headers={**base_headers, "Authorization": f"Bearer {jwt_a}"},
            json={"scenario_id": "pa_clinician_signed_review"},
        ).status_code == 429

        jwt_b = idp.sign(sub="user_beta_secret_id", now_epoch=fixed_now[0])
        res_b = client.post(
            "/api/evaluate",
            headers={**base_headers, "Authorization": f"Bearer {jwt_b}"},
            json={"scenario_id": "alloc_clinically_grounded"},
        )
        assert res_b.status_code == 200

        audit_a = client.get("/api/audit", headers={**base_headers, "Authorization": f"Bearer {jwt_a}"}).json()
        audit_b = client.get("/api/audit", headers={**base_headers, "Authorization": f"Bearer {jwt_b}"}).json()
        req_ids_a = {entry["request_id"] for entry in audit_a["entries"]}
        req_ids_b = {entry["request_id"] for entry in audit_b["entries"]}
        assert len(req_ids_a) == 2
        assert len(req_ids_b) == 1
        assert req_ids_a.isdisjoint(req_ids_b)
        assert all(entry["component"] == "prior_auth_gate" for entry in audit_a["entries"])
        assert all(entry["component"] == "proxy_bias_allocation_gate" for entry in audit_b["entries"])

        # Zero raw subject IDs persisted on disk (main DB + WAL/SHM); SHA-256(sub) digest IS stored
        usage_bytes = b"".join(
            p.read_bytes()
            for p in sorted(data_dir.glob("usage_store.sqlite*"))
            if p.is_file()
        )
        assert b"user_alpha_secret_id" not in usage_bytes
        assert b"user_beta_secret_id" not in usage_bytes
        assert sha256_user_digest("user_alpha_secret_id").encode("utf-8") in usage_bytes
    finally:
        app.state.service.close()


def test_m2_container_fly_and_ci_configs() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    dockerfile = (repo_root / "Dockerfile").read_text(encoding="utf-8")
    fly_toml = (repo_root / "fly.toml").read_text(encoding="utf-8")
    ci_yml = (repo_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

    assert "FROM node:24-slim AS web-builder" in dockerfile
    assert "FROM python:3.12-slim AS runtime" in dockerfile
    assert "uv sync --frozen --no-dev --no-install-project" in dockerfile
    assert "USER chronomirror" in dockerfile
    assert "CHRONOMIRROR_OPS_DATA_DIR=/data" in dockerfile
    assert "/health" in dockerfile

    assert 'app = "chronomirror-ops"' in fly_toml
    assert 'primary_region = "iad"' in fly_toml
    assert 'source = "chronomirror_ops_data"' in fly_toml
    assert 'destination = "/data"' in fly_toml
    assert 'CHRONOMIRROR_PUBLIC_ORIGIN = "https://ops.chronomirror.com"' in fly_toml

    assert "uv run pytest -q" in ci_yml
    assert "npx tsc --noEmit" in ci_yml
    assert "npm run build" in ci_yml
    assert "docker build" in ci_yml
    assert "/api/usage" in ci_yml
    assert 'test "${UNAUTH_CODE}" = "401"' in ci_yml
