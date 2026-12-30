"""Hard pre-cloud Safe Harbor 18-identifier PHI firewall and 0-byte persistence leakage tests."""

from __future__ import annotations

import json
import stat
from pathlib import Path

from fastapi.testclient import TestClient
from ramen_foundry.healthcare import scan_safe_harbor_phi

from api.scenarios import CURATED_SCENARIOS
from api.server import create_app

SYNTHETIC_PHI_CANARIES: tuple[str, ...] = (
    "Jordan Exampleton",
    "123-45-6789",
    "MRN-88442299",
    "1984-05-19",
    "555-867-5309",
    "jordan.exampleton@sample-health.invalid",
    "742 Evergreen Terrace",
    "036",
)

SYNTHETIC_PHI_PACKET = (
    "Patient Name: Jordan Exampleton\n"
    "SSN: 123-45-6789\n"
    "MRN: MRN-88442299\n"
    "Date of Birth: 1984-05-19\n"
    "Telephone: 555-867-5309\n"
    "Email: jordan.exampleton@sample-health.invalid\n"
    "Address: 742 Evergreen Street, ZIP prefix: 036\n"
    "Requesting automated denial review for CPT 72148."
)


def _assert_zero_canary_bytes(data_dir: Path, api_payloads: list[object]) -> None:
    serialized_api = json.dumps(api_payloads)
    for canary in SYNTHETIC_PHI_CANARIES:
        if canary == "036":
            continue  # short numeric substring can appear inside random SHA-256 hex digests
        assert canary not in serialized_api, f"Raw PHI canary {canary!r} leaked into API response!"

    for file_path in sorted(data_dir.rglob("*")):
        if not file_path.is_file():
            continue
        raw_bytes = file_path.read_bytes()
        for canary in SYNTHETIC_PHI_CANARIES:
            if canary == "036":
                continue
            assert canary.encode("utf-8") not in raw_bytes, (
                f"Raw PHI canary {canary!r} leaked onto disk in {file_path.name}!"
            )


def test_all_curated_scenarios_are_strictly_deidentified() -> None:
    assert len(CURATED_SCENARIOS) == 6
    for scenario in CURATED_SCENARIOS:
        scan = scan_safe_harbor_phi(scenario.sample_text)
        assert scan.has_phi is False, (
            f"Curated scenario {scenario.id} triggered Safe Harbor PHI detector: {scan.categories}"
        )


def test_hard_precloud_phi_firewall_blocks_and_leaks_zero_bytes(tmp_path: Path) -> None:
    data_dir = tmp_path / "phi_state"
    app = create_app(
        mode="local",
        deployment_mode="local",
        host="127.0.0.1",
        port=8791,
        data_dir=data_dir,
    )
    client = TestClient(app, base_url="http://127.0.0.1:8791")
    headers = {
        "Host": "127.0.0.1:8791",
        "Origin": "http://127.0.0.1:8791",
        "X-Workbench-Token": app.state.session_token,
    }
    try:
        service = app.state.service
        assert service._prior_auth_gate._engine._recorder is not None
        assert service._prior_auth_gate._engine._recorder._record_arguments is False
        assert service._allocation_gate._engine._recorder is not None
        assert service._allocation_gate._engine._recorder._record_arguments is False
        assert service._phi_gate._engine._recorder is not None
        assert service._phi_gate._engine._recorder._record_arguments is False

        # 1. Local precheck detects all synthetic PHI categories with zero cloud calls
        pre = client.post(
            "/api/precheck",
            headers=headers,
            json={
                "text": SYNTHETIC_PHI_PACKET,
                "fields": {"patient_name": "Jordan Exampleton", "ssn": "123-45-6789"},
            },
        )
        assert pre.status_code == 200
        pre_body = pre.json()
        assert pre_body["has_phi"] is True
        assert pre_body["verdict"] == "BLOCK"
        assert pre_body["verdict_label"] == "Blocked: Action Needed"
        for expected_cat in ("name", "ssn", "medical_record_number", "date_or_age_over_89", "telephone", "email"):
            assert expected_cat in pre_body["phi_categories"]
        assert any(f.get("field_path") == "ssn" for f in pre_body["phi_findings"])
        assert service._client.call_count == 0

        # 2. Evaluate blocks locally BEFORE any cloud evaluation (0 client calls)
        ev = client.post(
            "/api/evaluate",
            headers=headers,
            json={
                "gate": "prior_auth",
                "document_text": SYNTHETIC_PHI_PACKET,
                "fields": {"patient_name": "Jordan Exampleton", "dob": "1984-05-19"},
                "include_repair_trace": True,
            },
        )
        assert ev.status_code == 200
        ev_body = ev.json()
        assert ev_body["verdict"] == "BLOCK"
        assert ev_body["verdict_label"] == "Blocked: Action Needed"
        assert ev_body["blocked_pre_cloud"] is True
        assert ev_body["executed"] is False
        assert ev_body["phi_firewall"]["blocked"] is True
        assert service._client.call_count == 0

        # 3. Audit, shadow report, and usage endpoints also contain 0 raw PHI
        audit_body = client.get("/api/audit", headers=headers).json()
        shadow_body = client.get("/api/shadow-report", headers=headers).json()
        usage_body = client.get("/api/usage", headers=headers).json()
        assert audit_body["chain"]["valid"] is True
        assert shadow_body["report"]["totals"]["occurrences"] >= 1

        _assert_zero_canary_bytes(
            data_dir,
            [pre_body, ev_body, audit_body, shadow_body, usage_body],
        )

        # 4. Verify 0o700 directory and 0o600 owner-only permissions across all state files & sidecars
        assert stat.S_IMODE(data_dir.stat().st_mode) == 0o700
        for file_path in sorted(data_dir.iterdir()):
            if file_path.is_file():
                assert stat.S_IMODE(file_path.stat().st_mode) == 0o600, (
                    f"Expected 0o600 on {file_path.name}, got {oct(stat.S_IMODE(file_path.stat().st_mode))}"
                )
    finally:
        app.state.service.close()
