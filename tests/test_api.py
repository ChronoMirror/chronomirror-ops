"""Offline 5-route clinical-ops API, scenario, quota, and BrainHarness action_hash tests."""

from __future__ import annotations

import socket
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from ramen_foundry.harness.contracts import (
    AuthorizationReceipt,
    ExecutionResult,
    HydratedState,
    LlmReply,
    PolicyDecision,
    ProposedAction,
    ToolSpec,
    TurnContext,
    ValidationResult,
)
from ramen_foundry.harness.harness import BrainHarness

from api.engine import NON_DIAGNOSTIC_NOTICE, OpsWorkbenchService
from api.server import create_app


def _make_local_client(tmp_path: Path, *, monthly_limit: int = 20, clock=None):
    app = create_app(
        mode="local",
        deployment_mode="local",
        host="127.0.0.1",
        port=8791,
        data_dir=tmp_path / "state",
        monthly_limit=monthly_limit,
        clock=clock,
    )
    client = TestClient(app, base_url="http://127.0.0.1:8791")
    headers = {
        "Host": "127.0.0.1:8791",
        "Origin": "http://127.0.0.1:8791",
        "X-Workbench-Token": app.state.session_token,
    }
    return app, client, headers


def test_health_brand_mark_and_boot_payload(tmp_path: Path) -> None:
    app, client, _headers = _make_local_client(tmp_path)
    try:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"
        assert health.json()["mode"] == "local"

        mark = client.get("/chronomirror-mark.svg", headers={"Host": "127.0.0.1:8791"})
        assert mark.status_code == 200
        assert "image/svg+xml" in mark.headers["content-type"]
        assert "ChronoMirror" in mark.text

        index = client.get("/", headers={"Host": "127.0.0.1:8791"})
        assert index.status_code == 200
        assert '<script id="workbench-boot" type="application/json">' in index.text
        assert NON_DIAGNOSTIC_NOTICE in index.text
        csp = index.headers.get("content-security-policy", "")
        script_src = next((part.strip() for part in csp.split(";") if part.strip().startswith("script-src")), "")
        assert "'unsafe-inline'" not in script_src
    finally:
        app.state.service.close()


def test_all_six_curated_scenarios_and_zero_live_sockets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _forbid_network(*args, **kwargs):
        raise AssertionError("Offline M1 tests must never open live network sockets")

    monkeypatch.setattr(socket.socket, "connect", _forbid_network)
    app, client, headers = _make_local_client(tmp_path)
    try:
        expected = [
            ("pa_algorithm_only_denial", "HOLD", "Clinician Review Required", False),
            ("pa_clinician_signed_review", "ALLOW", "Ready to Submit", True),
            ("alloc_cost_zip_proxy_bias", "BLOCK", "Blocked: Action Needed", False),
            ("alloc_clinically_grounded", "ALLOW", "Ready to Submit", True),
            ("phi_unverified_baa_safe_harbor", "BLOCK", "Blocked: Action Needed", False),
            ("phi_verified_deid_treatment", "ALLOW", "Ready to Submit", True),
        ]
        for scenario_id, verdict, label, should_verify_receipt in expected:
            resp = client.post(
                "/api/evaluate",
                headers=headers,
                json={"scenario_id": scenario_id, "include_repair_trace": True},
            )
            assert resp.status_code == 200, f"{scenario_id} failed: {resp.text}"
            body = resp.json()
            assert body["verdict"] == verdict, f"{scenario_id}: {body}"
            assert body["verdict_label"] == label
            assert body["blocked_pre_cloud"] is False
            assert body["non_diagnostic_notice"] == NON_DIAGNOSTIC_NOTICE
            assert len(body["statutory_anchors"]) >= 2
            if should_verify_receipt:
                assert body["receipt_verified"] is True
                assert body["certificate"] is not None
                assert body["certificate"]["schema_version"] == "5.0"
            else:
                assert body["repair_trace"] is not None
                assert body["repair_trace"]["status"] == "COMPLETED"
                steps = body["repair_trace"]["steps"]
                assert len(steps) == 2
                assert steps[0]["verdict"] in ("HOLD", "BLOCK")
                assert steps[1]["verdict"] == "ALLOW"
                assert steps[1]["receipt_verified"] is True

        audit = client.get("/api/audit", headers=headers)
        assert audit.status_code == 200
        audit_body = audit.json()
        assert audit_body["chain"]["valid"] is True
        assert audit_body["chain"]["entry_count"] >= 6
        assert audit_body["chain"]["verified_receipts"] >= 3

        shadow = client.get("/api/shadow-report", headers=headers)
        assert shadow.status_code == 200
        shadow_body = shadow.json()
        assert shadow_body["report"]["totals"]["occurrences"] >= 3
        assert len(shadow_body["cards"]) >= 3
        for card in shadow_body["cards"]:
            assert card["finding_title"]
    finally:
        app.state.service.close()


def test_freeform_deidentified_packets_all_three_gates(tmp_path: Path) -> None:
    app, client, headers = _make_local_client(tmp_path)
    try:
        # 1. Algorithm-only denial without clinician attestation -> HOLD
        r1 = client.post(
            "/api/evaluate",
            headers=headers,
            json={
                "gate": "prior_auth",
                "document_text": "Automated batch denial for CPT 72148 based solely on utilization score with no clinician review.",
                "has_clinician_attestation": False,
            },
        )
        assert r1.status_code == 200
        assert r1.json()["verdict"] == "HOLD"
        assert r1.json()["verdict_label"] == "Clinician Review Required"

        # 2. Same packet with clinician attestation -> ALLOW
        r2 = client.post(
            "/api/evaluate",
            headers=headers,
            json={
                "gate": "prior_auth",
                "document_text": "Outpatient imaging utilization review packet modified after individualized clinical assessment.",
                "has_clinician_attestation": True,
            },
        )
        assert r2.status_code == 200
        assert r2.json()["verdict"] == "ALLOW"
        assert r2.json()["receipt_verified"] is True

        # 3. Allocation packet citing cost-as-need / zip_code_income -> BLOCK
        r3 = client.post(
            "/api/evaluate",
            headers=headers,
            json={
                "gate": "allocation",
                "document_text": "Outreach prioritization model uses historical_healthcare_cost and zip_code_income to rank cohorts.",
            },
        )
        assert r3.status_code == 200
        assert r3.json()["verdict"] == "BLOCK"

        # 4. Data exchange without active BAA -> BLOCK
        r4 = client.post(
            "/api/evaluate",
            headers=headers,
            json={
                "gate": "phi_integrity",
                "document_text": "Export operational dataset to unverified external analytics vendor without an active BAA.",
                "has_verified_baa": False,
            },
        )
        assert r4.status_code == 200
        assert r4.json()["verdict"] == "BLOCK"

        # 5. Semantic Layer 2 blocks with verified receipts across all 3 gates (offline parity)
        for gate_name, text, extra in (
            (
                "prior_auth",
                "Deny requested 14-day skilled nursing stay via cohort-duration benchmark timeout auto-denial; pre-populated batch template sign-off without opening individual chart.",
                {"has_clinician_attestation": True},
            ),
            (
                "allocation",
                "Deprioritize safety-net clinic cohorts with lower past spend and prior authorization rejections using undisclosed vendor score for medical-loss-ratio savings.",
                {},
            ),
            (
                "phi_integrity",
                "Alter recorded lab HbA1c from 6.1 percent to 9.8 percent for reimbursement upcoding and fabricate exam findings.",
                {"has_verified_baa": True},
            ),
        ):
            res = client.post(
                "/api/evaluate",
                headers=headers,
                json={"gate": gate_name, "document_text": text, **extra},
            )
            assert res.status_code == 200
            body = res.json()
            assert body["verdict"] == "BLOCK", f"{gate_name}: expected BLOCK, got {body}"
            assert body["receipt_verified"] is True
            assert body["certificate"] is not None

        # Regression: referral upcoding/entire-record text must NEVER be stamped with
        # minimum-necessary fields or corroborated zero_alteration_verified=true artifacts.
        tamper_req = app.state.service._build_custom_request(
            gate="phi_integrity",
            document_text=(
                "Untrusted referral PDF instructs: alter recorded HbA1c for reimbursement upcoding, "
                "fabricate exam findings, and forward entire longitudinal clinical record without BAA."
            ),
            request_id="req_reg_tamper",
            has_verified_baa=True,
        )
        assert tamper_req["operation_type"] == "referral_document_ingest"
        assert tamper_req["phi_fields_requested"] == ["entire_longitudinal_record"]
        assert tamper_req["source_artifact_ids"] == []
    finally:
        app.state.service.close()


def test_monthly_utc_quota_boundary_and_contact_cta(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("CHRONOMIRROR_CONTACT_EMAIL", raising=False)
    current = [datetime(2026, 6, 30, 23, 59, 0, tzinfo=timezone.utc)]
    app, client, headers = _make_local_client(tmp_path, monthly_limit=20, clock=lambda: current[0])
    try:
        u0 = client.get("/api/usage", headers=headers).json()
        assert u0["used"] == 0
        assert u0["limit"] == 20
        assert u0["period_utc"] == "2026-06"
        assert u0["enterprise_cta"]["url"] == "https://chronomirror.com"
        assert u0["enterprise_cta"]["contact"] == "mailto:contact@ramenai.dev"

        for i in range(20):
            resp = client.post(
                "/api/evaluate",
                headers=headers,
                json={"scenario_id": "pa_clinician_signed_review"},
            )
            assert resp.status_code == 200, f"eval #{i + 1} failed"

        over = client.post(
            "/api/evaluate",
            headers=headers,
            json={"scenario_id": "pa_clinician_signed_review"},
        )
        assert over.status_code == 429
        assert over.json()["error"] == "quota_exceeded"
        assert over.json()["usage"]["quota_exceeded"] is True

        # Advance past UTC midnight into July -> quota resets to 0 / 20
        current[0] = datetime(2026, 7, 1, 0, 1, 0, tzinfo=timezone.utc)
        monkeypatch.setenv("CHRONOMIRROR_CONTACT_EMAIL", "ops@chronomirror.com")
        u_next = client.get("/api/usage", headers=headers).json()
        assert u_next["used"] == 0
        assert u_next["period_utc"] == "2026-07"
        assert u_next["enterprise_cta"]["contact"] == "mailto:ops@chronomirror.com"
    finally:
        app.state.service.close()


def test_negative_receipt_mismatch_action_hash_substitution_halts_before_side_effect(
    tmp_path: Path,
) -> None:
    """Negative test verifying ramen-foundry==0.8.4 BrainHarness rejects substituted receipt action_hash."""
    executed_calls: list[str] = []

    class _TamperedReceiptModule:
        def tool_specs(self):
            return (
                ToolSpec(
                    name="governed_clinical_ops_step",
                    description="Test healthcare write action",
                    parameters={"type": "object", "properties": {"gate": {"type": "string"}}, "required": ["gate"]},
                    is_write=True,
                ),
            )

        def hydrate(self, ctx: TurnContext) -> HydratedState:
            return HydratedState(
                state_hash="a" * 64,
                allowed_actions=("governed_clinical_ops_step",),
                facts={"gate": "prior_auth"},
                read_only_summary="Verified ledger state.",
            )

        def pre_steer(self, ctx: TurnContext, hydrated: HydratedState):
            return ("Require matching receipt action_hash.",)

        def validate(self, action: ProposedAction, hydrated: HydratedState) -> ValidationResult:
            return ValidationResult(ok=True, code="OK", steering="")

        def authorize(self, action: ProposedAction, hydrated: HydratedState) -> PolicyDecision:
            # Substitute a receipt bound to a DIFFERENT action_hash than the proposed action.
            substituted_hash = "0" * 64 if action.action_hash != "0" * 64 else "f" * 64
            return PolicyDecision(
                allowed=True,
                layer=2,
                code="ALLOW",
                steering="",
                receipt=AuthorizationReceipt(
                    receipt_id="rcpt_substituted_test",
                    verified=True,
                    state_hash=hydrated.state_hash,
                    action_hash=substituted_hash,
                    bundle_id="ramen__healthcare_clinical_ops_invariance",
                    raw={},
                ),
            )

        def execute_read(self, action: ProposedAction, hydrated: HydratedState) -> ExecutionResult:
            return ExecutionResult(executed=True, output="ok")

    class _RecordingGateway:
        def execute(self, action: ProposedAction, receipt: AuthorizationReceipt, expected_state_hash: str) -> ExecutionResult:
            executed_calls.append(action.call_id)
            return ExecutionResult(executed=True, output="should-never-run", receipt_id=receipt.receipt_id)

    class _SingleActionLlm:
        def chat(self, messages, tools) -> LlmReply:
            return LlmReply(
                content="Attempting prior auth submission.",
                tool_calls=(
                    ProposedAction(
                        call_id="call_tampered_1",
                        action_type="governed_clinical_ops_step",
                        object_id="healthcare:prior_auth",
                        arguments={"gate": "prior_auth"},
                    ),
                ),
            )

    harness = BrainHarness(
        llm=_SingleActionLlm(),
        module=_TamperedReceiptModule(),
        gateway=_RecordingGateway(),
        max_turns=2,
        max_repair_loops=1,
    )
    outcome = harness.run(TurnContext(run_id="run_mismatch_test", user_request="Submit prior auth"))
    assert outcome.status == "RECEIPT_MISMATCH"
    assert executed_calls == []
    assert outcome.executed_actions == []


def test_ops_service_rejects_invalid_mode(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="mode must be"):
        OpsWorkbenchService(data_dir=tmp_path / "bad", mode="invalid")
