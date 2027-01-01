"""Permanent negative and positive-control security regression suite (all 7 audit rows)."""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import json
import os
import sqlite3
import stat
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi.testclient import TestClient
from ramen_foundry.core.journal import GENESIS_HASH

from api.auth import ClerkJwksVerifier, sha256_user_digest
from api.engine import OpsWorkbenchService
from api.security import ensure_private_dir, ensure_private_file
from api.server import create_app
from api.usage_store import SqliteUsageStore


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_to_b64url(val: int) -> str:
    length = max(1, (val.bit_length() + 7) // 8)
    return _b64url(val.to_bytes(length, "big"))


class _MockIdp:
    def __init__(self, issuer: str = "https://clerk.ops.chronomirror.com", kid: str = "kid-reg-1") -> None:
        self.issuer = issuer
        self.kid = kid
        self.jwks_hits = 0
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub = self.private_key.public_key().public_numbers()
        self.jwks = {
            "keys": [
                {
                    "kty": "RSA",
                    "kid": kid,
                    "use": "sig",
                    "alg": "RS256",
                    "n": _int_to_b64url(pub.n),
                    "e": _int_to_b64url(pub.e),
                }
            ]
        }

    def transport(self) -> httpx.MockTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            self.jwks_hits += 1
            if request.url.path == "/.well-known/jwks.json":
                return httpx.Response(200, json=self.jwks)
            return httpx.Response(404)

        return httpx.MockTransport(handler)

    def sign(
        self,
        *,
        sub: Any = "user_a",
        iss: Any = None,
        exp: Any = None,
        nbf: Any = None,
        iat: Any = None,
        alg: Any = "RS256",
        kid: Any = None,
        raw_claims_json: str | None = None,
        now_epoch: float = 1_800_000_000.0,
    ) -> str:
        header: dict[str, Any] = {"typ": "JWT", "alg": alg, "kid": self.kid if kid is None else kid}
        head_b64 = _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        if raw_claims_json is not None:
            body_b64 = _b64url(raw_claims_json.encode("utf-8"))
        else:
            claims: dict[str, Any] = {
                "sub": sub,
                "iss": self.issuer if iss is None else iss,
                "iat": int(now_epoch) - 5 if iat is None else iat,
                "exp": int(now_epoch) + 300 if exp is None else exp,
            }
            if nbf is not None:
                claims["nbf"] = nbf
            body_b64 = _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
        sig = self.private_key.sign(
            f"{head_b64}.{body_b64}".encode("ascii"),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        return f"{head_b64}.{body_b64}.{_b64url(sig)}"


def _make_hosted(
    tmp_path: Path,
    *,
    ip_rpm: int = 200,
    user_rpm: int = 200,
    monthly_limit: int = 20,
    require_https_proxy: bool | None = None,
    clock_ref: list[float] | None = None,
):
    idp = _MockIdp()
    now_ref = clock_ref if clock_ref is not None else [1_800_000_000.0]
    verifier = ClerkJwksVerifier(
        jwks_url="https://clerk.ops.chronomirror.com/.well-known/jwks.json",
        issuer="https://clerk.ops.chronomirror.com",
        leeway_seconds=30.0,
        min_refresh_interval_seconds=30.0,
        clock=lambda: now_ref[0],
        transport=idp.transport(),
    )
    app = create_app(
        mode="local",
        deployment_mode="hosted",
        public_origin="https://ops.chronomirror.com",
        data_dir=tmp_path / "hosted_data",
        jwt_verifier=verifier,
        clerk_publishable_key="pk_test_ops",
        clerk_frontend_api_url="https://clerk.ops.chronomirror.com",
        ip_rate_limit_rpm=ip_rpm,
        user_rate_limit_rpm=user_rpm,
        monthly_limit=monthly_limit,
        require_https_proxy=require_https_proxy,
    )
    client = TestClient(app, base_url="https://ops.chronomirror.com")
    return app, client, idp, now_ref


def _make_local(tmp_path: Path, *, monthly_limit: int = 20):
    data_dir = tmp_path / "local_data"
    app = create_app(
        mode="local",
        deployment_mode="local",
        host="127.0.0.1",
        port=8791,
        data_dir=data_dir,
        monthly_limit=monthly_limit,
    )
    client = TestClient(app, base_url="http://127.0.0.1:8791")
    headers = {
        "Host": "127.0.0.1:8791",
        "Origin": "http://127.0.0.1:8791",
        "X-Workbench-Token": app.state.session_token,
    }
    return app, client, headers, data_dir


def test_row1_per_tenant_storage_isolation_for_audit_and_shadow_report(tmp_path: Path) -> None:
    app, client, idp, now_ref = _make_hosted(tmp_path)
    base = {
        "Host": "ops.chronomirror.com",
        "Origin": "https://ops.chronomirror.com",
        "X-Forwarded-Proto": "https",
    }
    jwt_a = idp.sign(sub="tenant_alice_iso", now_epoch=now_ref[0])
    jwt_b = idp.sign(sub="tenant_bob_iso", now_epoch=now_ref[0])
    digest_a = sha256_user_digest("tenant_alice_iso")
    digest_b = sha256_user_digest("tenant_bob_iso")
    try:
        # User A triggers a block, a pre-cloud PHI block, and an allow
        assert client.post(
            "/api/evaluate",
            headers={**base, "Authorization": f"Bearer {jwt_a}"},
            json={"scenario_id": "alloc_cost_zip_proxy_bias"},
        ).status_code == 200
        assert client.post(
            "/api/evaluate",
            headers={**base, "Authorization": f"Bearer {jwt_a}"},
            json={"gate": "prior_auth", "document_text": "SSN: 123-45-6789"},
        ).status_code == 200
        assert client.post(
            "/api/evaluate",
            headers={**base, "Authorization": f"Bearer {jwt_a}"},
            json={"scenario_id": "pa_clinician_signed_review"},
        ).status_code == 200

        # User B (zero evaluations) sees zero cards, zero occurrences, zero journal count, GENESIS_HASH
        sr_b = client.get("/api/shadow-report", headers={**base, "Authorization": f"Bearer {jwt_b}"}).json()
        assert sr_b["cards"] == []
        assert sr_b["report"]["totals"]["occurrences"] == 0
        assert sr_b["report"]["journal"]["entries"] == 0

        aud_b = client.get("/api/audit", headers={**base, "Authorization": f"Bearer {jwt_b}"}).json()
        assert aud_b["entries"] == []
        assert aud_b["chain"]["entry_count"] == 0
        assert aud_b["chain"]["head_hash"] == GENESIS_HASH
        assert aud_b["chain"]["verified_receipts"] == 0

        # User B runs 1 evaluation -> seq starts at 1, prev_hash is GENESIS_HASH, separate directory
        assert client.post(
            "/api/evaluate",
            headers={**base, "Authorization": f"Bearer {jwt_b}"},
            json={"scenario_id": "phi_verified_deid_treatment"},
        ).status_code == 200

        aud_a = client.get("/api/audit", headers={**base, "Authorization": f"Bearer {jwt_a}"}).json()
        aud_b2 = client.get("/api/audit", headers={**base, "Authorization": f"Bearer {jwt_b}"}).json()
        a_hashes = {e["entry_hash"] for e in aud_a["entries"]}
        b_prev_hashes = {e["prev_hash"] for e in aud_b2["entries"]}
        assert a_hashes.isdisjoint(b_prev_hashes)
        assert min(e["seq"] for e in aud_b2["entries"]) == 1
        assert any(e["seq"] == 1 and e["prev_hash"] == GENESIS_HASH for e in aud_b2["entries"])
        assert aud_b2["chain"]["entry_count"] == len(aud_b2["entries"])
        assert aud_a["chain"]["head_hash"] != aud_b2["chain"]["head_hash"]

        # Verify tenant directories live under tenants/<digest[:32]>/ with 0o700 / 0o600 permissions
        tenant_a_dir = tmp_path / "hosted_data" / "tenants" / digest_a[:32]
        tenant_b_dir = tmp_path / "hosted_data" / "tenants" / digest_b[:32]
        assert tenant_a_dir.is_dir() and tenant_b_dir.is_dir()
        assert stat.S_IMODE(tenant_a_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(tenant_b_dir.stat().st_mode) == 0o700
        for p in (*tenant_a_dir.iterdir(), *tenant_b_dir.iterdir()):
            if p.is_file():
                assert stat.S_IMODE(p.stat().st_mode) == 0o600
    finally:
        app.state.service.close()


def test_row2_separate_text_fields_scan_and_all_obfuscated_phi_blocked_precloud(tmp_path: Path) -> None:
    app, client, headers, data_dir = _make_local(tmp_path, monthly_limit=50)
    svc = app.state.service
    cloud_payloads: list[str] = []
    orig_eval = svc._client._inner.evaluate_compliance

    def _spy(input_text: str, **kwargs: Any) -> Any:
        cloud_payloads.append(input_text)
        return orig_eval(input_text, **kwargs)

    svc._client._inner.evaluate_compliance = _spy  # type: ignore[method-assign]
    try:
        # 1. fields={"document": "clean"} must NEVER shadow document_text
        r_shadow = client.post(
            "/api/evaluate",
            headers=headers,
            json={
                "gate": "prior_auth",
                "document_text": "Review for Jordan Exampleton, SSN 123-45-6789, MRN-88442299",
                "fields": {"document": "clean benign text"},
                "known_names": ["Jordan Exampleton"],
                "has_clinician_attestation": True,
            },
        )
        assert r_shadow.status_code == 200
        body = r_shadow.json()
        assert body["blocked_pre_cloud"] is True
        assert body["verdict"] == "BLOCK"
        assert cloud_payloads == []
        assert svc._client.call_count == 0

        # 2. All 17 obfuscated Safe Harbor variants blocked pre-cloud with 0 cloud calls and 0 quota deducted
        obfuscated = [
            ("ssn_spaces", "Case review for member 123 45 6789 outpatient imaging."),
            ("ssn_dots_labeled", "Case review SSN: 123.45.6789 outpatient imaging."),
            ("ssn_unicode_hyphen", "Case review SSN: 123\u201145\u20116789 outpatient imaging."),
            ("ssn_null_byte", "Case review SSN: 123\x00-45-6789 outpatient imaging."),
            ("dob_us_hyphen", "Prior auth DOB: 05-19-1984 for CPT 97110."),
            ("dob_dotted", "Prior auth DOB: 05.19.1984 for CPT 97110."),
            ("dob_euro", "Prior auth DOB: 19 May 1984 for CPT 97110."),
            ("dob_2digit_yr", "Prior auth DOB: 05/19/84 for CPT 97110."),
            ("age_92yo", "Prior auth for 92yo enrollee outpatient PT."),
            ("phone_paren_nospace", "Callback Phone: (555)867-5309 for CPT 97110."),
            ("phone_compact", "Callback Phone: 5558675309 for CPT 97110."),
            ("mrn_chart_num", "Review Chart #: 88442299 for outpatient therapy."),
            ("mrn_patient_id", "Review Patient ID: PT-884422 for outpatient therapy."),
            ("name_patient_colon", "Patient: Jordan Exampleton requests outpatient PT."),
            ("name_dear_mr", "Dear Mr. Jordan Exampleton, your prior auth review is pending."),
            ("name_last_first", "Patient Name: Exampleton, Jordan. Outpatient imaging request."),
            ("email_null_byte", "Contact jordan\x00@sample.invalid for follow-up."),
        ]
        for label, text in obfuscated:
            res = client.post(
                "/api/evaluate",
                headers=headers,
                json={"gate": "prior_auth", "document_text": text, "has_clinician_attestation": True},
            )
            assert res.status_code == 200, label
            ev = res.json()
            assert ev["blocked_pre_cloud"] is True, f"{label} was not arrested pre-cloud"
            assert ev["verdict"] == "BLOCK", label
            assert ev["usage"]["used"] == 0, f"{label} unexpectedly deducted quota"

        assert cloud_payloads == []
        assert svc._client.call_count == 0

        # 3. fields.age float > 89 and raw PHI string inside fields.age must be caught
        p_float = client.post("/api/precheck", headers=headers, json={"text": "clean", "fields": {"age": 95.5}}).json()
        assert p_float["has_phi"] is True
        p_str = client.post(
            "/api/precheck",
            headers=headers,
            json={"text": "clean", "fields": {"age": "Patient Name: Jordan Exampleton SSN 123-45-6789"}},
        ).json()
        assert p_str["has_phi"] is True

        # 4. Positive control: safe 90+ age, safe age <= 89, and de-identified packet pass cleanly
        p_ok = client.post(
            "/api/precheck",
            headers=headers,
            json={"text": "De-identified utilization review for CPT 97110.", "fields": {"age": "90+", "zip": "902"}},
        ).json()
        assert p_ok["has_phi"] is False

        # 5. Zero raw PHI persisted anywhere on disk
        canaries = (
            b"Jordan Exampleton",
            b"Exampleton, Jordan",
            b"123-45-6789",
            b"123 45 6789",
            b"123.45.6789",
            b"05-19-1984",
            b"5558675309",
            b"PT-884422",
            b"sample.invalid",
        )
        for p in sorted(data_dir.rglob("*")):
            if p.is_file():
                raw = p.read_bytes()
                for canary in canaries:
                    assert canary not in raw, f"{canary!r} persisted in {p.name}"
    finally:
        svc.close()


def test_row3_zero_phi_in_field_keys_and_422_responses(tmp_path: Path) -> None:
    app, client, headers, data_dir = _make_local(tmp_path)
    key_canary = "KEYCANARY-Jordan-Exampleton-987-65-4321"
    err_canary = "ERRCANARY-Jordan-999-88-7777"
    extra_key_canary = "EXTRAKEY_Jordan_111_22_3333"
    try:
        # Dict key containing raw PHI must never echo in response, audit, shadow report, or disk
        r_key = client.post(
            "/api/evaluate",
            headers=headers,
            json={"gate": "prior_auth", "document_text": "clean", "fields": {key_canary: {"ssn": "123-45-6789"}}},
        )
        assert r_key.status_code == 200
        assert r_key.json()["blocked_pre_cloud"] is True
        assert key_canary not in r_key.text

        audit_txt = client.get("/api/audit", headers=headers).text
        shadow_txt = client.get("/api/shadow-report", headers=headers).text
        assert key_canary not in audit_txt
        assert key_canary not in shadow_txt

        # Malformed types and extra forbidden fields must strip raw "input" and unknown keys from 422
        r_type = client.post(
            "/api/evaluate",
            headers=headers,
            json={"gate": "prior_auth", "document_text": [err_canary]},
        )
        assert r_type.status_code == 422
        assert err_canary not in r_type.text
        assert '"input"' not in r_type.text

        r_extra = client.post(
            "/api/evaluate",
            headers=headers,
            json={"gate": "prior_auth", "document_text": "clean", extra_key_canary: err_canary},
        )
        assert r_extra.status_code == 422
        assert err_canary not in r_extra.text
        assert extra_key_canary not in r_extra.text

        # Unknown scenario_id 404 must not echo caller input
        r_404 = client.post("/api/evaluate", headers=headers, json={"scenario_id": err_canary})
        assert r_404.status_code == 404
        assert err_canary not in r_404.text

        # Confirm zero canary bytes across all files in data_dir (SQLite, WAL/SHM, journal, BlockStore)
        for p in sorted(data_dir.rglob("*")):
            if p.is_file():
                raw = p.read_bytes()
                assert key_canary.encode("utf-8") not in raw, f"key_canary persisted in {p.name}"
                assert err_canary.encode("utf-8") not in raw, f"err_canary persisted in {p.name}"
    finally:
        app.state.service.close()


def test_row4_https_required_rightmost_ip_dup_headers_jwks_cooldown_and_finite_jwt(tmp_path: Path) -> None:
    now_ref = [1_800_000_000.0]
    app, client, idp, _ = _make_hosted(tmp_path, ip_rpm=3, user_rpm=100, clock_ref=now_ref)
    jwt_a = idp.sign(sub="user_row4", now_epoch=now_ref[0])
    base = {"Host": "ops.chronomirror.com", "Origin": "https://ops.chronomirror.com"}
    try:
        # 1. Omitted X-Forwarded-Proto -> 403 in hosted mode by default
        omitted = client.get("/api/usage", headers={**base, "Authorization": f"Bearer {jwt_a}"})
        assert omitted.status_code == 403
        assert omitted.json()["error"] == "https_required"

        # 2. Leftmost XFF rotation cannot evade IP rate limit (rightmost proxy hop is used)
        codes = [
            client.get(
                "/api/usage",
                headers={
                    **base,
                    "X-Forwarded-Proto": "https",
                    "X-Forwarded-For": f"198.51.100.{i + 1}, 203.0.113.50",
                    "Authorization": f"Bearer {jwt_a}",
                },
            ).status_code
            for i in range(5)
        ]
        assert codes == [200, 200, 200, 429, 429]

        # 3. Fly-Client-IP takes priority over XFF
        fly_codes = [
            client.get(
                "/api/usage",
                headers={
                    **base,
                    "X-Forwarded-Proto": "https",
                    "Fly-Client-IP": "203.0.113.77",
                    "X-Forwarded-For": f"198.51.100.{i + 20}",
                    "Authorization": f"Bearer {jwt_a}",
                },
            ).status_code
            for i in range(4)
        ]
        assert fly_codes == [200, 200, 200, 429]

        # 4. Duplicate Origin or Host headers rejected immediately (403)
        dup_status: list[int] = []

        async def _call_dup(extra_headers: list[tuple[bytes, bytes]]) -> int:
            status_holder: list[int] = []
            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "GET",
                "scheme": "http",
                "path": "/api/usage",
                "raw_path": b"/api/usage",
                "query_string": b"",
                "headers": [
                    (b"x-forwarded-proto", b"https"),
                    (b"fly-client-ip", b"203.0.113.88"),
                    (b"authorization", f"Bearer {jwt_a}".encode("latin-1")),
                    *extra_headers,
                ],
                "client": ("127.0.0.1", 12345),
                "server": ("ops.chronomirror.com", 443),
            }

            async def recv():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(msg):
                if msg["type"] == "http.response.start":
                    status_holder.append(msg["status"])

            await app(scope, recv, send)
            return status_holder[0]

        dup_status.append(
            asyncio.run(
                _call_dup(
                    [
                        (b"host", b"ops.chronomirror.com"),
                        (b"origin", b"https://evil.example"),
                        (b"origin", b"https://ops.chronomirror.com"),
                    ]
                )
            )
        )
        dup_status.append(
            asyncio.run(
                _call_dup(
                    [
                        (b"host", b"evil.example"),
                        (b"host", b"ops.chronomirror.com"),
                        (b"origin", b"https://ops.chronomirror.com"),
                    ]
                )
            )
        )
        assert dup_status == [403, 403]
    finally:
        app.state.service.close()

    # 5. JWKS 30s unknown-kid refresh cooldown + non-finite NaN/Inf JWT claims -> 401
    now_ref2 = [1_800_000_000.0]
    app2, client2, idp2, _ = _make_hosted(tmp_path / "jwks", ip_rpm=500, user_rpm=500, clock_ref=now_ref2)
    h2 = {
        "Host": "ops.chronomirror.com",
        "Origin": "https://ops.chronomirror.com",
        "X-Forwarded-Proto": "https",
    }
    try:
        # Warm cache with valid token (1 JWKS fetch)
        ok_tok = idp2.sign(sub="warm_user", now_epoch=now_ref2[0])
        assert client2.get("/api/usage", headers={**h2, "Authorization": f"Bearer {ok_tok}"}).status_code == 200
        assert idp2.jwks_hits == 1

        # 10 distinct unknown-kid requests within 30s cooldown trigger ZERO additional JWKS fetches
        for i in range(10):
            bad_kid_tok = idp2.sign(kid=f"unknown-kid-{i}", now_epoch=now_ref2[0])
            r = client2.get("/api/usage", headers={**h2, "Authorization": f"Bearer {bad_kid_tok}"})
            assert r.status_code == 401
        assert idp2.jwks_hits == 1

        # After 31s elapses, next unknown-kid triggers exactly 1 refresh attempt (cooldown resets)
        now_ref2[0] += 31.0
        assert client2.get(
            "/api/usage",
            headers={**h2, "Authorization": f"Bearer {idp2.sign(kid='unknown-after-cooldown', now_epoch=now_ref2[0])}"},
        ).status_code == 401
        assert idp2.jwks_hits == 2

        # NaN / Infinity exp and nbf rejected cleanly with 401 (never 500 or 200)
        for bad_claims in (
            f'{{"sub":"u","iss":"{idp2.issuer}","iat":{int(now_ref2[0])-5},"exp":NaN}}',
            f'{{"sub":"u","iss":"{idp2.issuer}","iat":{int(now_ref2[0])-5},"exp":Infinity}}',
            f'{{"sub":"u","iss":"{idp2.issuer}","iat":{int(now_ref2[0])-5},"exp":{int(now_ref2[0])+300},"nbf":NaN}}',
        ):
            tok = idp2.sign(raw_claims_json=bad_claims, now_epoch=now_ref2[0])
            r_nf = client2.get("/api/usage", headers={**h2, "Authorization": f"Bearer {tok}"})
            assert r_nf.status_code == 401
    finally:
        app2.state.service.close()

    # 6. Explicit test-only opt-out require_https_proxy=False allows omitted X-Forwarded-Proto
    app3, client3, idp3, now_ref3 = _make_hosted(tmp_path / "optout", require_https_proxy=False)
    try:
        tok3 = idp3.sign(sub="optout_user", now_epoch=now_ref3[0])
        r_opt = client3.get(
            "/api/usage",
            headers={"Host": "ops.chronomirror.com", "Authorization": f"Bearer {tok3}"},
        )
        assert r_opt.status_code == 200
    finally:
        app3.state.service.close()


def test_row5_redos_bounded_email_and_fields_depth_and_node_caps(tmp_path: Path) -> None:
    app, client, headers, _ = _make_local(tmp_path)
    try:
        # 50 KB adversarial email-like payloads must scan well below 400 ms CI budget
        for payload in (
            "a@" + "a." * 25000 + "!",
            "a." * 25000 + "@!",
            "a@" * 25000,
        ):
            t0 = time.perf_counter()
            r = client.post("/api/precheck", headers=headers, json={"text": payload})
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert r.status_code == 200
            assert elapsed_ms < 400.0, f"Precheck exceeded 400 ms ReDoS cap: {elapsed_ms:.1f} ms"

        # Deeply nested fields (> 8 levels, including 1100 levels) return clean 422 (never 500)
        deep: Any = {"ok": "v"}
        for _ in range(10):
            deep = {"a": deep}
        assert client.post("/api/precheck", headers=headers, json={"text": "clean", "fields": deep}).status_code == 422

        very_deep: Any = {"ok": "v"}
        for _ in range(1100):
            very_deep = {"a": very_deep}
        assert client.post("/api/precheck", headers=headers, json={"text": "clean", "fields": very_deep}).status_code == 422

        # Excessive node count (> 256 nodes) returns clean 422
        wide = {f"k{i}": "v" for i in range(300)}
        assert client.post("/api/precheck", headers=headers, json={"text": "clean", "fields": wide}).status_code == 422
    finally:
        app.state.service.close()


def test_row6_unbilled_errors_and_phi_blocks_plus_atomic_concurrent_quotas(tmp_path: Path) -> None:
    app, client, idp, now_ref = _make_hosted(tmp_path, ip_rpm=500, user_rpm=500, monthly_limit=20)
    jwt_a = idp.sign(sub="user_quota_atomic", now_epoch=now_ref[0])
    headers = {
        "Host": "ops.chronomirror.com",
        "Origin": "https://ops.chronomirror.com",
        "X-Forwarded-Proto": "https",
        "Authorization": f"Bearer {jwt_a}",
    }
    try:
        # 404, 422, and pre-cloud PHI blocks must burn 0 quota credits
        assert client.post("/api/evaluate", headers=headers, json={"scenario_id": "missing_id"}).status_code == 404
        assert client.post("/api/evaluate", headers=headers, json={"gate": "prior_auth", "document_text": "   "}).status_code == 422
        assert client.post("/api/evaluate", headers=headers, json={"document_text": "clean"}).status_code == 422
        phi_res = client.post("/api/evaluate", headers=headers, json={"gate": "prior_auth", "document_text": "SSN 123 45 6789"})
        assert phi_res.status_code == 200
        assert phi_res.json()["blocked_pre_cloud"] is True
        assert client.get("/api/usage", headers=headers).json()["used"] == 0

        # 25-thread concurrent burst against limit 20 -> exactly 20 ALLOW (0 STALE_LEDGER) + 5 x 429
        def _fire(_idx: int):
            r = client.post("/api/evaluate", headers=headers, json={"scenario_id": "pa_clinician_signed_review"})
            return r.status_code, r.json().get("verdict"), r.json().get("findings")

        with concurrent.futures.ThreadPoolExecutor(max_workers=25) as pool:
            results = list(pool.map(_fire, range(25)))

        ok_200 = [x for x in results if x[0] == 200]
        rate_429 = [x for x in results if x[0] == 429]
        assert len(ok_200) == 20
        assert len(rate_429) == 5
        assert all(verdict == "ALLOW" for _, verdict, _ in ok_200)
        assert not any(findings and "STALE_LEDGER" in findings for _, _, findings in ok_200)
        assert client.get("/api/usage", headers=headers).json()["used"] == 20
    finally:
        app.state.service.close()

    # 4-connection cross-process SqliteUsageStore race against limit 10 -> strictly 10 granted, 10 denied, used == 10
    db_path = tmp_path / "xconn" / "usage_store.sqlite"
    stores = [SqliteUsageStore(db_path, monthly_limit=10) for _ in range(4)]
    try:
        def _consume(idx: int) -> bool:
            ok, _ = stores[idx % len(stores)].consume_if_available("user_xconn")
            return ok

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            outcomes = list(pool.map(_consume, range(20)))
        assert outcomes.count(True) == 10
        assert outcomes.count(False) == 10
        assert stores[0].get_usage("user_xconn").used == 10
    finally:
        for s in stores:
            s.close()


def test_row7_symlinks_audit_parity_csp_no_unsafe_inline_dialog_and_repo_files(tmp_path: Path) -> None:
    # 1. Symlink rejection on ensure_private_file, ensure_private_dir, SqliteUsageStore, and OpsWorkbenchService
    victim_file = tmp_path / "victim.txt"
    victim_file.write_text("KEEP", encoding="utf-8")
    os.chmod(victim_file, 0o644)
    link_file = tmp_path / "link_usage.sqlite"
    link_file.symlink_to(victim_file)
    with pytest.raises(PermissionError):
        ensure_private_file(link_file)
    assert stat.S_IMODE(victim_file.stat().st_mode) == 0o644

    victim_dir = tmp_path / "victim_dir"
    victim_dir.mkdir(mode=0o755)
    os.chmod(victim_dir, 0o755)
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(victim_dir)
    with pytest.raises(PermissionError):
        ensure_private_dir(link_dir)
    assert stat.S_IMODE(victim_dir.stat().st_mode) == 0o755

    svc_dir = tmp_path / "svc_sym"
    svc_dir.mkdir(mode=0o700)
    (svc_dir / "decision_journal.jsonl").symlink_to(victim_file)
    with pytest.raises(PermissionError):
        OpsWorkbenchService(data_dir=svc_dir, mode="local")
    assert victim_file.read_text(encoding="utf-8") == "KEEP"

    # 2. /api/audit rejects substituted receipts with blank payload_hash or mismatched receipt_id
    app, client, headers, data_dir = _make_local(tmp_path / "audit_parity")
    try:
        ev1 = client.post("/api/evaluate", headers=headers, json={"scenario_id": "pa_clinician_signed_review"}).json()
        conn = sqlite3.connect(str(data_dir / "usage_store.sqlite"))
        r1_json = conn.execute(
            "SELECT receipt_json FROM receipt_records WHERE request_id = ?", (ev1["request_id"],)
        ).fetchone()[0]
        app.state.service._journal.append(
            {
                "event": "decision",
                "component": "prior_auth_gate",
                "outcome": "EXECUTED",
                "request_id": "req_sub_blank_hash",
                "findings": [],
                "receipt_id": "rcpt_wrong_id",
                "payload_hash": None,
            }
        )
        app.state.service._journal.append(
            {
                "event": "decision",
                "component": "prior_auth_gate",
                "outcome": "EXECUTED",
                "request_id": "req_sub_wrong_id",
                "findings": [],
                "receipt_id": "rcpt_wrong_id_2",
                "payload_hash": ev1["payload_hash"],
            }
        )
        for req_id, rid, ph in (
            ("req_sub_blank_hash", "rcpt_wrong_id", None),
            ("req_sub_wrong_id", "rcpt_wrong_id_2", ev1["payload_hash"]),
        ):
            conn.execute(
                "INSERT INTO receipt_records (request_id, user_digest, created_at, gate, scenario_id, mode, verdict, layer, "
                "receipt_id, payload_hash, receipt_verified, statutory_anchors_json, receipt_json, public_key_kid) "
                "VALUES (?, 'local', '2027-01-01T00:00:00Z', 'prior_auth', NULL, 'local', 'ALLOW', 2, "
                "?, ?, 1, '[]', ?, 'chronomirror_local_demo_pk_v1')",
                (req_id, rid, ph, r1_json),
            )
        conn.commit()
        conn.close()

        aud = client.get("/api/audit", headers=headers).json()
        by_req = {e["request_id"]: e for e in aud["entries"]}
        assert by_req["req_sub_blank_hash"]["signature_status"] == "failed"
        assert by_req["req_sub_wrong_id"]["signature_status"] == "failed"
    finally:
        app.state.service.close()

    # 3. CSP drops 'unsafe-inline' from script-src, includes form-action 'self', and /auth/dialog uses json.dumps + external JS
    app_h, client_h, idp_h, _ = _make_hosted(tmp_path / "csp")
    try:
        home = client_h.get("/", headers={"Host": "ops.chronomirror.com"})
        assert home.status_code == 200
        csp = home.headers["content-security-policy"]
        script_src = next(part.strip() for part in csp.split(";") if part.strip().startswith("script-src"))
        assert "'unsafe-inline'" not in script_src
        assert "form-action 'self'" in csp
        assert '<script id="workbench-boot" type="application/json">' in home.text

        dlg = client_h.get("/auth/dialog", headers={"Host": "ops.chronomirror.com"})
        assert dlg.status_code == 200
        assert '<script id="auth-dialog-config" type="application/json">' in dlg.text
        assert '<script src="/auth/dialog.js" defer></script>' in dlg.text
        assert "__HOSTED_DIALOG_TEST_TOKEN__" not in dlg.text

        dlg_js = client_h.get("/auth/dialog.js", headers={"Host": "ops.chronomirror.com"})
        assert dlg_js.status_code == 200
        assert "javascript" in dlg_js.headers["content-type"]
        assert "auth-dialog-config" in dlg_js.text
    finally:
        app_h.state.service.close()

    # 4. /auth/dialog newline/script-tag config safely JSON-encoded
    app_nl = create_app(
        mode="local",
        deployment_mode="hosted",
        public_origin="https://ops.chronomirror.com",
        data_dir=tmp_path / "dlg_nl",
        jwt_verifier=ClerkJwksVerifier(
            jwks_url="https://clerk.ops.chronomirror.com/.well-known/jwks.json",
            issuer="https://clerk.ops.chronomirror.com",
            transport=idp_h.transport(),
        ),
        clerk_publishable_key="pk_test\n</script><script>alert(1)</script>",
        clerk_frontend_api_url="https://clerk.ops.chronomirror.com",
    )
    try:
        nl_html = TestClient(app_nl, base_url="https://ops.chronomirror.com").get(
            "/auth/dialog", headers={"Host": "ops.chronomirror.com"}
        ).text
        assert "</script><script>alert(1)" not in nl_html
        assert "<\\/script>" in nl_html
    finally:
        app_nl.state.service.close()

    # 5. hostedAuth.ts checks event.source === popup; SECURITY.md and close-external-prs.yml exist
    repo_root = Path(__file__).resolve().parent.parent
    hosted_auth_ts = (repo_root / "web" / "src" / "lib" / "hostedAuth.ts").read_text(encoding="utf-8")
    assert "event.source !== popup" in hosted_auth_ts

    security_md = repo_root / "SECURITY.md"
    assert security_md.is_file()
    sec_text = security_md.read_text(encoding="utf-8")
    assert "contact@ramenai.dev" in sec_text
    assert "Private Vulnerability Reporting" in sec_text

    close_prs = repo_root / ".github" / "workflows" / "close-external-prs.yml"
    assert close_prs.is_file()
    assert "pull_request_target" in close_prs.read_text(encoding="utf-8")
