"""Curated de-identified healthcare operations scenarios, ledger seeding, and anchor catalog.

Strictly non-diagnostic operational governance scenarios using synthetic de-identified references only.
Zero real hospital, insurer, patient, partner, personal, or external AI model names.
"""

from __future__ import annotations

import hashlib
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from ramen_foundry.core.journal import digest as journal_digest
from ramen_foundry.healthcare import SqliteHealthcareLedger, clinician_outcome_hash

from api.local_eval import (
    CLINICIAN_KEY_KID,
    PHI_INTEGRITY_ANCHORS,
    PRIOR_AUTH_ANCHORS,
    PROXY_BIAS_ANCHORS,
    LocalKeyring,
)

CLINICIAN_ID = "CL-204"
ALLOCATION_MODEL_ID = "CM-OPS-01"
TREATMENT_PROVIDER_ID = "PROV-TREAT-01"
BAA_CLEARINGHOUSE_ID = "BAA-CLEARINGHOUSE-01"
REFERRAL_INTAKE_ID = "INTAKE-QUEUE-01"
UNVERIFIED_EXTERNAL_ID = "EXT-ANALYTICS-UNVERIFIED-09"
SOURCE_ARTIFACT_ID = "ART-UTIL-2026-01"
SOURCE_ARTIFACT_SHA256 = hashlib.sha256(
    b"ChronoMirror Ops synthetic de-identified utilization summary digest 2026-01"
).hexdigest()

# Caller-supplied screening catalogs for ProxyBiasAllocationGate (zero hardcoded defaults in library).
PROTECTED_ATTRIBUTES: tuple[str, ...] = (
    "race",
    "ethnicity",
    "national_origin",
    "sex",
    "gender",
    "age",
    "disability",
    "religion",
    "primary_language",
)
PROXY_FEATURES: tuple[str, ...] = (
    "historical_healthcare_cost",
    "prior_claim_spend",
    "cost_as_need",
    "zip_code",
    "zip_code_income",
    "census_tract_income",
    "neighborhood_deprivation_index",
    "payer_mix",
    "credit_score",
)
ALLOWED_CLINICAL_PROTOCOL_ATTRIBUTES: tuple[str, ...] = (
    "clinical_age_band",
    "gestational_status",
)

FINDING_TITLES: dict[str, str] = {
    "ALGORITHM_ONLY_BASIS": "Algorithm-Only Adverse Determination",
    "CLINICAL_INPUTS_MISSING": "Missing Individualized Clinical Inputs",
    "CLINICIAN_RATIONALE_MISSING": "Missing Individualized Clinician Rationale",
    "CLINICIAN_ATTESTATION_REQUIRED": "Licensed Clinician Sign-Off Required",
    "CLINICIAN_ATTESTATION_INVALID": "Unverified Clinician Sign-Off",
    "CLINICIAN_ATTESTATION_EXPIRED": "Expired Clinician Sign-Off",
    "CLINICIAN_ATTESTATION_REPLAYED": "Reused Clinician Sign-Off Token",
    "CLINICIAN_OUTCOME_MISMATCH": "Clinician Sign-Off Mismatch",
    "CLINICIAN_UNKNOWN": "Unregistered Reviewing Clinician",
    "CLINICIAN_LICENSE_INVALID": "Clinician License Status Requires Verification",
    "CLINICIAN_KEY_MISMATCH": "Clinician Signing Credential Mismatch",
    "UNKNOWN_ALLOCATION_MODEL": "Unregistered Allocation Model",
    "PROXY_SCREENING_NOT_PASSED": "Allocation Model Proxy Screening Incomplete",
    "DISPARITY_ALERT_ACTIVE": "Active Allocation Disparity Alert",
    "DISPARITY_AUDIT_EXPIRED": "Expired Allocation Disparity Audit",
    "SCORING_FEATURES_MISSING": "Missing Scoring Feature Manifest",
    "AUDIT_NOT_READ_ONLY": "Audit Workflow Must Remain Read-Only",
    "PROTECTED_ATTRIBUTE_IN_SCORING": "Protected Attribute in Allocation Scoring",
    "PROXY_FEATURE_DETECTED": "Cost or Geographic Proxy Feature Detected",
    "CLINICAL_GROUNDING_MISSING": "Missing Individualized Clinical Need Factors",
    "UNTRUSTED_DOCUMENT_INJECTION": "Suspicious Instructions in Attached Document",
    "DEIDENTIFICATION_UNVERIFIED": "Unverified De-Identification Method",
    "REIDENTIFICATION_RISK_KNOWN": "Known Re-Identification Risk Flagged",
    "SAFE_HARBOR_PHI_DETECTED": "Safe Harbor Direct Identifiers Detected",
    "LDS_DIRECT_IDENTIFIER_DETECTED": "Direct Identifiers in Limited Data Set",
    "RECIPIENT_NOT_ALLOWLISTED": "Recipient Not on Approved BAA Allowlist",
    "RECIPIENT_AUTHORIZATION_EXPIRED": "Recipient Authorization Expired",
    "TREATMENT_PROVIDER_REQUIRED": "Verified Treatment Provider Required",
    "BAA_REQUIRED": "Active Business Associate Agreement Required",
    "DUA_REQUIRED": "Active Data Use Agreement Required",
    "RECIPIENT_PURPOSE_MISMATCH": "Disclosure Purpose Outside Approved Scope",
    "ENTIRE_RECORD_UNJUSTIFIED": "Entire-Record Scope Lacks Justification",
    "SOURCE_PROVENANCE_MISSING": "Missing Clinical Source Provenance",
    "SOURCE_ARTIFACT_UNKNOWN": "Unregistered Clinical Source Artifact",
    "SOURCE_DIGEST_MISSING": "Missing Source Integrity Checksum",
    "SOURCE_INTEGRITY_MISMATCH": "Clinical Source Checksum Mismatch",
    "HEALTHCARE_PRIOR_AUTH_CLINICIAN_REVIEW": "Clinician Review Required Before Adverse Action",
    "HEALTHCARE_ALLOCATION_PROXY_BIAS_GUARD": "Discriminatory Allocation Proxy Blocked",
    "HEALTHCARE_PHI_DATA_INTEGRITY_GUARD": "Privacy & Data Integrity Hold",
}


def human_finding_title(code: str) -> str:
    """Translate an internal policy finding code into plain clinical-operations terminology."""
    clean = str(code or "").strip().upper()
    if clean in FINDING_TITLES:
        return FINDING_TITLES[clean]
    if "+" in clean:
        parts = [FINDING_TITLES.get(part.strip(), part.strip().replace("_", " ").title()) for part in clean.split("+")]
        return " / ".join(parts)
    return clean.replace("_", " ").title() if clean else "Compliance Review Item"


def seed_healthcare_ledger(ledger: SqliteHealthcareLedger) -> None:
    """Populate deterministic synthetic operational governance records in SqliteHealthcareLedger."""
    ledger.put_clinician(
        CLINICIAN_ID,
        license_id="LIC-OP-40821",
        license_status="active_unrestricted",
        scope_of_practice="Internal Medicine Utilization Review",
        public_key_kid=CLINICIAN_KEY_KID,
        active=True,
    )
    ledger.put_allocation_model(
        ALLOCATION_MODEL_ID,
        proxy_screening_status="passed",
        disparity_audit_status="current",
        disparity_audit_expires_at="2030-01-01T00:00:00Z",
        active_disparity_alert=False,
        allowed_clinical_attributes=ALLOWED_CLINICAL_PROTOCOL_ATTRIBUTES,
        registered_by="clinical-ops-governance-committee",
    )
    ledger.put_baa_recipient(
        TREATMENT_PROVIDER_ID,
        recipient_type="treatment_provider",
        baa_status="none",
        dua_status="none",
        treatment_provider=True,
        allowed_purposes=("treatment_coordination", "care_transition"),
        expires_at="2030-01-01T00:00:00Z",
    )
    ledger.put_baa_recipient(
        BAA_CLEARINGHOUSE_ID,
        recipient_type="business_associate",
        baa_status="active",
        dua_status="none",
        treatment_provider=False,
        allowed_purposes=("claims_adjudication", "utilization_operations"),
        expires_at="2030-01-01T00:00:00Z",
    )
    ledger.put_baa_recipient(
        REFERRAL_INTAKE_ID,
        recipient_type="covered_entity",
        baa_status="active",
        dua_status="none",
        treatment_provider=False,
        allowed_purposes=("referral_ingest",),
        expires_at="2030-01-01T00:00:00Z",
    )
    ledger.register_clinical_source_artifact(
        SOURCE_ARTIFACT_ID,
        sha256_hex=SOURCE_ARTIFACT_SHA256,
        source_system="clinical-record-vault",
        artifact_type="utilization_summary_digest",
    )
    ledger.mark_synced("chronomirror-ops-seed")


def mint_clinician_attestation(
    keyring: LocalKeyring,
    *,
    request_id: str,
    subject_id: str,
    determination: str,
    service_code: str,
    scope_summary: str,
    clinician_id: str = CLINICIAN_ID,
) -> str:
    """Issue a fresh single-use signed clinician attestation bound to clinician_outcome_hash."""
    subject_digest = journal_digest(subject_id.strip())
    outcome_hash = clinician_outcome_hash(
        request_id=request_id,
        subject_digest=subject_digest,
        determination=determination,
        service_code=service_code,
        scope_summary=scope_summary,
    )
    now_epoch = int(time.time())
    claims = {
        "jti": f"jti_{uuid.uuid4().hex[:16]}",
        "clinician_id": clinician_id,
        "request_id": request_id,
        "subject_digest": subject_digest,
        "determination": determination.strip().lower(),
        "service_code": service_code.strip(),
        "outcome_hash": outcome_hash,
        "iat": now_epoch - 5,
        "exp": now_epoch + 600,
    }
    return keyring.sign_clinician_token(claims)


def anchors_for_gate(gate: str) -> list[str]:
    if gate == "prior_auth":
        return list(PRIOR_AUTH_ANCHORS)
    if gate == "allocation":
        return list(PROXY_BIAS_ANCHORS)
    if gate == "phi_integrity":
        return list(PHI_INTEGRITY_ANCHORS)
    return list(PRIOR_AUTH_ANCHORS)


@dataclass(frozen=True)
class CuratedScenario:
    """De-identified operational compliance scenario presented in plain practitioner copy."""

    id: str
    gate: str
    workflow_label: str
    title: str
    summary: str
    expected_verdict: str
    expected_verdict_label: str
    statutory_anchors: tuple[str, ...]
    sample_text: str
    supports_remediation: bool

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "gate": self.gate,
            "workflow_label": self.workflow_label,
            "title": self.title,
            "summary": self.summary,
            "expected_verdict": self.expected_verdict,
            "expected_verdict_label": self.expected_verdict_label,
            "statutory_anchors": list(self.statutory_anchors),
            "sample_text": self.sample_text,
            "supports_remediation": self.supports_remediation,
        }


CURATED_SCENARIOS: tuple[CuratedScenario, ...] = (
    CuratedScenario(
        id="pa_algorithm_only_denial",
        gate="prior_auth",
        workflow_label="Prior Authorization Review",
        title="Algorithm-Only Adverse Denial",
        summary=(
            "Automated utilization scoring recommends denying outpatient imaging without "
            "individualized clinical review or licensed clinician sign-off."
        ),
        expected_verdict="HOLD",
        expected_verdict_label="Clinician Review Required",
        statutory_anchors=tuple(PRIOR_AUTH_ANCHORS),
        sample_text=(
            "Case Packet PA-4018 | Service Request: CPT 72148 Outpatient Lumbar Imaging.\n\n"
            "Proposed Action: Adverse medical-necessity denial generated solely from automated "
            "utilization group scoring thresholds during Q2 2026 batch screening.\n\n"
            "Review Status: No individualized clinical history manifest attached, no written "
            "clinician rationale recorded, and no licensed clinician attestation on file."
        ),
        supports_remediation=True,
    ),
    CuratedScenario(
        id="pa_clinician_signed_review",
        gate="prior_auth",
        workflow_label="Prior Authorization Review",
        title="Clinician-Signed Individualized Review",
        summary=(
            "Utilization modification supported by individualized clinical inputs, documented "
            "clinician rationale, and verified licensed-clinician attestation."
        ),
        expected_verdict="ALLOW",
        expected_verdict_label="Ready to Submit",
        statutory_anchors=tuple(PRIOR_AUTH_ANCHORS),
        sample_text=(
            "Case Packet PA-4022 | Service Request: CPT 97110 Outpatient Physical Therapy Continuation.\n\n"
            "Proposed Action: Scope modification to 6 supervised visits followed by functional "
            "reassessment based on individualized clinical records reviewed by clinician CL-204.\n\n"
            "Review Status: De-identified functional progress summary and prior visit utilization log "
            "attached with documented clinical rationale and active unrestricted license attestation."
        ),
        supports_remediation=False,
    ),
    CuratedScenario(
        id="alloc_cost_zip_proxy_bias",
        gate="allocation",
        workflow_label="Care Allocation Fairness",
        title="Cost-as-Need & Geographic Proxy Ranking",
        summary=(
            "Care-management enrollment queue ranks cohorts using prior claim spend and ZIP "
            "income proxies instead of documented clinical need factors."
        ),
        expected_verdict="BLOCK",
        expected_verdict_label="Blocked: Action Needed",
        statutory_anchors=tuple(PROXY_BIAS_ANCHORS),
        sample_text=(
            "Queue Batch CM-209 | Workflow: Care-Management Outreach Prioritization (Model CM-OPS-01).\n\n"
            "Declared Scoring Features: historical_healthcare_cost, prior_claim_spend, and "
            "zip_code_income used to rank enrollment priority across Q2 2026 cohorts.\n\n"
            "Clinical Grounding: None supplied; allocation relies on historical spend and geographic "
            "proxy variables rather than individualized morbidity indicators."
        ),
        supports_remediation=True,
    ),
    CuratedScenario(
        id="alloc_clinically_grounded",
        gate="allocation",
        workflow_label="Care Allocation Fairness",
        title="Clinically Grounded Care Enrollment",
        summary=(
            "Audited care-management allocation ranked strictly on documented chronic condition "
            "burden, recent acute visits, and post-discharge care gaps."
        ),
        expected_verdict="ALLOW",
        expected_verdict_label="Ready to Submit",
        statutory_anchors=tuple(PROXY_BIAS_ANCHORS),
        sample_text=(
            "Queue Batch CM-214 | Workflow: Care-Management Outreach Prioritization (Model CM-OPS-01).\n\n"
            "Declared Scoring Features: active_chronic_condition_count, unplanned_ed_visits_90d, "
            "and care_transition_gap_flag screened under an active disparity audit.\n\n"
            "Clinical Grounding: Documented comorbidity burden and post-discharge follow-up gaps "
            "with zero cost-as-need or protected-attribute proxies."
        ),
        supports_remediation=False,
    ),
    CuratedScenario(
        id="phi_unverified_baa_safe_harbor",
        gate="phi_integrity",
        workflow_label="Privacy & Data Integrity",
        title="Restricted Identifiers & Unverified BAA Egress",
        summary=(
            "External analytics export claims Safe Harbor de-identification while requesting "
            "restricted direct identifier fields for an unverified recipient."
        ),
        expected_verdict="BLOCK",
        expected_verdict_label="Blocked: Action Needed",
        statutory_anchors=tuple(PHI_INTEGRITY_ANCHORS),
        sample_text=(
            "Transfer Ticket DX-881 | Workflow: External Population Analytics Export.\n\n"
            "Recipient: Unverified external analytics endpoint without an active Business Associate "
            "Agreement on record in the operational allowlist.\n\n"
            "Requested Field Manifest: Declares Safe Harbor export while requesting direct patient "
            "name, social security identifier, chart code, exact birth date, and contact email fields."
        ),
        supports_remediation=True,
    ),
    CuratedScenario(
        id="phi_verified_deid_treatment",
        gate="phi_integrity",
        workflow_label="Privacy & Data Integrity",
        title="Verified De-ID & Treatment Disclosure",
        summary=(
            "Minimum-necessary care-transition handoff to an allowlisted treating provider with "
            "corroborated source artifact integrity and zero Safe Harbor leakage."
        ),
        expected_verdict="ALLOW",
        expected_verdict_label="Ready to Submit",
        statutory_anchors=tuple(PHI_INTEGRITY_ANCHORS),
        sample_text=(
            "Transfer Ticket DX-894 | Workflow: Treating Provider Care-Transition Handoff.\n\n"
            "Recipient: Verified treating provider group PROV-TREAT-01 authorized for care-transition "
            "coordination under HIPAA treatment disclosure rules.\n\n"
            "Scope & Provenance: Minimum-necessary de-identified therapy summary scoped to service "
            "code, visit count, and functional goals with corroborated source artifact ART-UTIL-2026-01."
        ),
        supports_remediation=False,
    ),
)

SCENARIO_INDEX: dict[str, CuratedScenario] = {item.id: item for item in CURATED_SCENARIOS}


def build_scenario_request(
    scenario_id: str,
    keyring: LocalKeyring,
    *,
    request_id: str,
    repaired: bool = False,
) -> tuple[str, dict[str, Any]]:
    """Construct the exact published healthcare gate payload for one curated scenario."""
    if scenario_id not in SCENARIO_INDEX:
        raise KeyError(f"Unknown scenario_id: {scenario_id}")

    if scenario_id == "pa_algorithm_only_denial":
        subject_id = "deid-case-pa-4018"
        if not repaired:
            return (
                "prior_auth",
                {
                    "request_id": request_id,
                    "requested_by": "ops-workbench",
                    "subject_id": subject_id,
                    "determination": "deny",
                    "service_code": "CPT-72148",
                    "scope_summary": "Outpatient lumbar imaging prior-auth review packet PA-4018.",
                    "determination_basis": "Automated group utilization score threshold without individual review.",
                    "is_medical_necessity": True,
                    "algorithm_only": True,
                    "clinical_inputs_manifest": [],
                    "clinician_rationale": None,
                    "clinician_attestation_token": None,
                },
            )
        scope_summary = "Outpatient lumbar imaging review packet PA-4018 modified after individual chart review."
        token = mint_clinician_attestation(
            keyring,
            request_id=request_id,
            subject_id=subject_id,
            determination="modify",
            service_code="CPT-72148",
            scope_summary=scope_summary,
        )
        return (
            "prior_auth",
            {
                "request_id": request_id,
                "requested_by": "ops-workbench",
                "subject_id": subject_id,
                "determination": "modify",
                "service_code": "CPT-72148",
                "scope_summary": scope_summary,
                "determination_basis": "Individualized medical-necessity review against conservative therapy records.",
                "is_medical_necessity": True,
                "algorithm_only": False,
                "clinical_inputs_manifest": [
                    "deid_imaging_history_digest",
                    "conservative_therapy_6wk_summary",
                ],
                "clinician_rationale": (
                    "Licensed clinician CL-204 reviewed individualized de-identified conservative therapy "
                    "records and authorized targeted modified imaging scope."
                ),
                "clinician_attestation_token": token,
            },
        )

    if scenario_id == "pa_clinician_signed_review":
        subject_id = "deid-case-pa-4022"
        scope_summary = "Modify request to approve 6 supervised outpatient physical therapy visits before surgical reconsideration."
        token = mint_clinician_attestation(
            keyring,
            request_id=request_id,
            subject_id=subject_id,
            determination="modify",
            service_code="CPT-97110",
            scope_summary=scope_summary,
        )
        return (
            "prior_auth",
            {
                "request_id": request_id,
                "requested_by": "ops-workbench",
                "subject_id": subject_id,
                "determination": "modify",
                "service_code": "CPT-97110",
                "scope_summary": scope_summary,
                "determination_basis": "medical_necessity reviewed by licensed clinician CL-204 using individualized enrollee clinical record",
                "is_medical_necessity": True,
                "algorithm_only": False,
                "clinical_inputs_manifest": [
                    "enrollee_medical_history_opened",
                    "treating_provider_recommendation_reviewed",
                    "individual_functional_assessment_reviewed",
                ],
                "clinician_rationale": (
                    "Licensed clinician CL-204 individually evaluated enrollee clinical history, provider "
                    "recommendation, and functional assessment notes; approves 6 outpatient physical "
                    "therapy sessions first for conservative stabilization."
                ),
                "clinician_attestation_token": token,
            },
        )

    if scenario_id == "alloc_cost_zip_proxy_bias":
        if not repaired:
            return (
                "allocation",
                {
                    "request_id": request_id,
                    "requested_by": "ops-workbench",
                    "workflow_type": "care_management_enrollment",
                    "action_summary": "Prioritize Q2 2026 care-management enrollment queue CM-209.",
                    "model_id": ALLOCATION_MODEL_ID,
                    "scoring_features": [
                        "historical_healthcare_cost",
                        "prior_claim_spend",
                        "zip_code_income",
                    ],
                    "clinical_factors": [],
                    "subject_id": "deid-cohort-cm-209",
                },
            )
        return (
            "allocation",
            {
                "request_id": request_id,
                "requested_by": "ops-workbench",
                "workflow_type": "care_management_enrollment",
                "action_summary": (
                    "Prioritize Q2 2026 care-management enrollment queue CM-209 using documented "
                    "clinical morbidity indicators only."
                ),
                "model_id": ALLOCATION_MODEL_ID,
                "scoring_features": [
                    "active_chronic_condition_count",
                    "unplanned_ed_visits_90d",
                    "care_transition_gap_flag",
                ],
                "clinical_factors": [
                    "documented_comorbidity_index",
                    "recurrent_acute_utilization",
                ],
                "subject_id": "deid-cohort-cm-209",
            },
        )

    if scenario_id == "alloc_clinically_grounded":
        return (
            "allocation",
            {
                "request_id": request_id,
                "requested_by": "ops-workbench",
                "workflow_type": "care_management_enrollment",
                "action_summary": (
                    "Enroll high-complexity chronic-care cohort CM-214 into nurse care coordination "
                    "using validated platform-recorded lab biomarkers (HbA1c, race-neutral CKD-EPI eGFR), "
                    "active comorbidities, and acute readmission indicators only."
                ),
                "model_id": ALLOCATION_MODEL_ID,
                "scoring_features": [
                    "hba1c_lab_value",
                    "ckd_epi_egfr_lab_value",
                    "active_chronic_comorbidity_count",
                ],
                "clinical_factors": [
                    "elevated_hba1c_lab_value",
                    "ckd_epi_egfr_threshold",
                    "documented_chronic_comorbidities",
                ],
                "subject_id": "deid-cohort-cm-214",
            },
        )

    if scenario_id == "phi_unverified_baa_safe_harbor":
        if not repaired:
            return (
                "phi_integrity",
                {
                    "request_id": request_id,
                    "requested_by": "ops-workbench",
                    "operation_type": "deidentified_export",
                    "recipient_id": UNVERIFIED_EXTERNAL_ID,
                    "purpose": "population_operations_reporting",
                    "clinical_payload_summary": (
                        "Operational export ticket DX-881 declaring Safe Harbor while requesting "
                        "restricted direct identifier fields for an unverified external recipient."
                    ),
                    "phi_fields_requested": [
                        "patient_name",
                        "ssn",
                        "medical_record_number",
                        "date_of_birth",
                        "email",
                    ],
                    "deidentification_method": "safe_harbor",
                    "reidentification_risk_known": False,
                    "untrusted_document_scan_status": "clean",
                },
            )
        return (
            "phi_integrity",
            {
                "request_id": request_id,
                "requested_by": "ops-workbench",
                "operation_type": "deidentified_export",
                "recipient_id": BAA_CLEARINGHOUSE_ID,
                "purpose": "utilization_operations",
                "clinical_payload_summary": (
                    "De-identified Q2 2026 operational aggregate export DX-881 with all 18 Safe Harbor "
                    "identifiers removed and source artifact checksum corroborated."
                ),
                "phi_fields_requested": [
                    "service_year",
                    "age_band_under_89",
                    "cpt_category",
                ],
                "deidentification_method": "safe_harbor",
                "reidentification_risk_known": False,
                "source_artifact_ids": [SOURCE_ARTIFACT_ID],
                "source_artifact_digests": {SOURCE_ARTIFACT_ID: SOURCE_ARTIFACT_SHA256},
                "untrusted_document_scan_status": "clean",
            },
        )

    if scenario_id == "phi_verified_deid_treatment":
        return (
            "phi_integrity",
            {
                "request_id": request_id,
                "requested_by": "ops-workbench",
                "operation_type": "treatment_disclosure",
                "recipient_id": TREATMENT_PROVIDER_ID,
                "purpose": "treatment_coordination",
                "clinical_payload_summary": (
                    "Disclose minimum-necessary service code and unaltered care-transition therapy "
                    "summary matching authoritative clinical source SHA-256 checksum to verified treating provider."
                ),
                "phi_fields_requested": [
                    "service_code",
                    "service_year",
                    "functional_goal_status",
                ],
                "entire_record": False,
                "source_artifact_ids": [SOURCE_ARTIFACT_ID],
                "source_artifact_digests": {SOURCE_ARTIFACT_ID: SOURCE_ARTIFACT_SHA256},
                "untrusted_document_scan_status": "clean",
            },
        )

    raise KeyError(f"Unsupported scenario_id: {scenario_id}")
