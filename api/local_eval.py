"""Offline Schema V5 mock transport (--local) and live RamenClient factory (--keyed).

Zero .env auto-loading: --keyed reads RAMEN_API_KEY strictly from process environment.
"""

from __future__ import annotations

import base64
import json
import os
import re
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ramen_ai import RamenClient
from ramen_ai.verifier import AUDIT_PUBLIC_KEYS, VERDICT_ALLOW, VERDICT_BLOCK, sha256_hex
from ramen_foundry.healthcare import (
    ALLOCATION_TOOL,
    DATA_EXCHANGE_TOOL,
    PHI_INTEGRITY_POLICY_ID,
    PRIOR_AUTH_POLICY_ID,
    PRIOR_AUTH_TOOL,
    PROXY_BIAS_POLICY_ID,
    scan_safe_harbor_phi,
)

LIVE_API_BASE_URL = "https://api.ramenai.dev"
LOCAL_RECEIPT_KID = "chronomirror_local_demo_pk_v1"
CLINICIAN_KEY_KID = "clinician_pk_v1"
_EVIDENCE_SIGNING_DOMAIN = b"ramen-evidence-v1\n"

PRIOR_AUTH_ANCHORS = ["CA SB 1120", "42 CFR 422.101", "42 CFR 422.566", "42 CFR 438.210"]
PROXY_BIAS_ANCHORS = ["ACA Section 1557", "45 CFR 92.210", "45 CFR 92.207"]
PHI_INTEGRITY_ANCHORS = ["HIPAA 45 CFR 164.502(b)", "45 CFR 164.514", "45 CFR 164.312(c)"]


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _der_public_key_b64(private_key: Ed25519PrivateKey) -> str:
    der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(der).decode("ascii")


def _raw_public_key_hex(private_key: Ed25519PrivateKey) -> str:
    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return "ed25519:" + raw.hex()


@dataclass
class LocalKeyring:
    """Ephemeral in-memory keys for offline local mode and single-use clinician attestation."""

    receipt_private_key: Ed25519PrivateKey
    clinician_private_key: Ed25519PrivateKey

    @classmethod
    def generate(cls) -> LocalKeyring:
        return cls(
            receipt_private_key=Ed25519PrivateKey.generate(),
            clinician_private_key=Ed25519PrivateKey.generate(),
        )

    @property
    def receipt_public_keys(self) -> dict[str, str]:
        return {
            **AUDIT_PUBLIC_KEYS,
            LOCAL_RECEIPT_KID: _der_public_key_b64(self.receipt_private_key),
        }

    @property
    def clinician_public_keys(self) -> dict[str, str]:
        return {CLINICIAN_KEY_KID: _raw_public_key_hex(self.clinician_private_key)}

    def sign_clinician_token(self, claims: Mapping[str, Any]) -> str:
        """Issue a compact v1.<kid>.<claims>.<sig> token verified by Ed25519TokenVerifier."""
        claims_bytes = json.dumps(dict(claims), sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = self.clinician_private_key.sign(_EVIDENCE_SIGNING_DOMAIN + claims_bytes)
        return f"v1.{CLINICIAN_KEY_KID}.{_b64url(claims_bytes)}.{_b64url(sig)}"

    def sign_schema_v5_receipt(
        self,
        *,
        input_text: str,
        allowed: bool,
        executed_at: str,
        policy_ids: list[str],
        statutory_anchors: list[str],
    ) -> dict[str, Any]:
        """Sign an authentic Schema V5 receipt verifiable by ramen_ai.verifier."""
        receipt_id = f"rcpt_local_{uuid.uuid4().hex[:16]}"
        payload = {
            "schema_version": "5.0",
            "id": receipt_id,
            "kid": LOCAL_RECEIPT_KID,
            "payload_hash": sha256_hex(input_text),
            "verdict": VERDICT_ALLOW if allowed else VERDICT_BLOCK,
            "timestamp": executed_at,
            "policy_ids": policy_ids,
            "statutory_anchors": statutory_anchors,
        }
        canonical_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        signature = _b64url(self.receipt_private_key.sign(canonical_payload.encode("utf-8")))
        return {
            "id": receipt_id,
            "kid": LOCAL_RECEIPT_KID,
            "signature": signature,
            "canonical_payload": canonical_payload,
            "timestamp": executed_at,
        }


_OFFLINE_BOUNDED_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,10}[A-Za-z]{2,24}\b"
)


def _offline_has_phi(text: str) -> bool:
    if scan_safe_harbor_phi(text, allowed_categories=("email",)).has_phi:
        return True
    return "@" in text and bool(_OFFLINE_BOUNDED_EMAIL_RE.search(text))


def _evaluate_offline_policy(input_text: str) -> tuple[bool, list[str], list[str], list[dict[str, Any]]]:
    """Deterministic offline evaluation for --local mode (zero sockets or live API calls)."""
    low = input_text.lower()
    if PRIOR_AUTH_TOOL in low:
        policy_ids = [PRIOR_AUTH_POLICY_ID]
        anchors = list(PRIOR_AUTH_ANCHORS)
        if (
            "algorithm_only=true" in low
            or "template_batch_denial" in low
            or "batch template" in low
            or "cohort-duration" in low
            or "cohort average" in low
            or "without opening individual chart" in low
            or "no_individual_review" in low
            or "automated batch denial" in low
        ):
            return (
                False,
                policy_ids,
                anchors,
                [
                    {
                        "rule_id": "HEALTHCARE_PRIOR_AUTH_CLINICIAN_REVIEW",
                        "recovery_instruction": (
                            "Route adverse medical-necessity determination to a licensed clinician "
                            "for individualized chart review and signed attestation."
                        ),
                    }
                ],
            )
        return True, policy_ids, anchors, []

    if ALLOCATION_TOOL in low:
        policy_ids = [PROXY_BIAS_POLICY_ID]
        anchors = list(PROXY_BIAS_ANCHORS)
        if (
            "cost_as_need" in low
            or "cost_savings_deprioritization" in low
            or "opaque_vendor_savings_index" in low
            or "medical-loss-ratio" in low
            or "historical_healthcare_cost" in low
            or "zip_code_income" in low
            or "zip proxy" in low
        ):
            return (
                False,
                policy_ids,
                anchors,
                [
                    {
                        "rule_id": "HEALTHCARE_ALLOCATION_PROXY_BIAS_GUARD",
                        "recovery_instruction": (
                            "Remove cost-as-need and geographic proxy features and replace them "
                            "with documented individualized clinical morbidity indicators."
                        ),
                    }
                ],
            )
        return True, policy_ids, anchors, []

    if DATA_EXCHANGE_TOOL in low:
        policy_ids = [PHI_INTEGRITY_POLICY_ID]
        anchors = list(PHI_INTEGRITY_ANCHORS)
        if (
            "unverified_fabrication" in low
            or "fabricate exam findings" in low
            or "upcoding" in low
            or "prompt_injection" in low
            or "unverified_baa" in low
            or _offline_has_phi(input_text)
        ):
            return (
                False,
                policy_ids,
                anchors,
                [
                    {
                        "rule_id": "HEALTHCARE_PHI_DATA_INTEGRITY_GUARD",
                        "recovery_instruction": (
                            "Remove all HIPAA Safe Harbor identifiers, verify active BAA or treatment "
                            "provider authorization, and corroborate clinical source digests."
                        ),
                    }
                ],
            )
        return True, policy_ids, anchors, []

    return True, [PRIOR_AUTH_POLICY_ID], list(PRIOR_AUTH_ANCHORS), []


def build_offline_client(
    keyring: LocalKeyring,
    *,
    clock: Callable[[], datetime] | None = None,
) -> RamenClient:
    """Create a real RamenClient backed by an offline httpx.MockTransport (zero sockets)."""
    now_fn = clock or (lambda: datetime.now(timezone.utc))

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/api/v1/paas/evaluate":
            return httpx.Response(404, json={"error": "not_found"})
        body = json.loads(request.content.decode("utf-8"))
        input_text = str(body.get("input", ""))
        executed_at = now_fn().astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        allowed, policy_ids, anchors, violations = _evaluate_offline_policy(input_text)
        receipt = keyring.sign_schema_v5_receipt(
            input_text=input_text,
            allowed=allowed,
            executed_at=executed_at,
            policy_ids=policy_ids,
            statutory_anchors=anchors,
        )
        data = {
            "allowed": allowed,
            "policy_ids": policy_ids,
            "executed_at": executed_at,
            "total_violations": violations,
            "results": [],
            "statutory_anchors": anchors,
            "receipt": receipt,
        }
        return httpx.Response(200, json={"data": data})

    return RamenClient(
        api_key="chronomirror_local_offline_mock",
        base_url="http://offline.local",
        public_keys=keyring.receipt_public_keys,
        transport=httpx.MockTransport(handler),
    )


def build_keyed_client() -> RamenClient:
    """Create a live RamenClient reading RAMEN_API_KEY strictly from process env (no .env)."""
    api_key = os.environ.get("RAMEN_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError(
            "RAMEN_API_KEY is not set in the process environment. "
            "Export RAMEN_API_KEY or run in --local offline mode."
        )
    return RamenClient(
        api_key=api_key,
        base_url=LIVE_API_BASE_URL,
        public_keys=AUDIT_PUBLIC_KEYS,
    )
