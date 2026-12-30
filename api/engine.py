"""Thin Clinical-Ops Governance Engine composing published ramen foundry 0.8.2 primitives.

Zero duplicated core or healthcare gate, ledger, journal, block-store, or harness classes.
Enforces a hard pre-cloud Safe Harbor 18-identifier PHI firewall before any cloud evaluation.
"""

from __future__ import annotations

import hashlib
import re
import threading
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ramen_ai.verifier import AUDIT_PUBLIC_KEYS, VERDICT_ALLOW, VERDICT_BLOCK, _signed_payload
from ramen_foundry.core.block_store import BlockObservation
from ramen_foundry.core.journal import DecisionJournal, JsonlDecisionJournal, verify_journal
from ramen_foundry.core.shadow_report import render_shadow_report
from ramen_foundry.core.sqlite_block_store import SqliteBlockStore
from ramen_foundry.harness.checkpoint import SqliteCheckpointStore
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
    receipt_matches_action,
)
from ramen_foundry.harness.harness import BrainHarness
from ramen_foundry.harness.memory_adapter import FoundryMemoryPort
from ramen_foundry.healthcare import (
    DATA_EXCHANGE_TOOL,
    HEALTHCARE_BUNDLE_ID,
    AllocationInstruction,
    AllocationResult,
    DataExchangeInstruction,
    DataExchangeResult,
    PhiDataIntegrityGate,
    PriorAuthGate,
    PriorAuthInstruction,
    PriorAuthResult,
    ProxyBiasAllocationGate,
    SqliteHealthcareLedger,
    redact_safe_harbor_phi,
    scan_phi_field_names,
    scan_safe_harbor_phi,
)

from api.local_eval import (
    PHI_INTEGRITY_ANCHORS,
    PRIOR_AUTH_ANCHORS,
    PROXY_BIAS_ANCHORS,
    LocalKeyring,
    build_keyed_client,
    build_offline_client,
)
from api.scenarios import (
    ALLOCATION_MODEL_ID,
    ALLOWED_CLINICAL_PROTOCOL_ATTRIBUTES,
    BAA_CLEARINGHOUSE_ID,
    CURATED_SCENARIOS,
    PROTECTED_ATTRIBUTES,
    PROXY_FEATURES,
    REFERRAL_INTAKE_ID,
    SCENARIO_INDEX,
    SOURCE_ARTIFACT_ID,
    SOURCE_ARTIFACT_SHA256,
    TREATMENT_PROVIDER_ID,
    UNVERIFIED_EXTERNAL_ID,
    anchors_for_gate,
    build_scenario_request,
    human_finding_title,
    mint_clinician_attestation,
    seed_healthcare_ledger,
)
from api.security import ensure_private_dir, ensure_private_file
from api.usage_store import FREEMIUM_MONTHLY_LIMIT, LOCAL_USER_DIGEST, SqliteUsageStore

NON_DIAGNOSTIC_NOTICE = (
    "Non-diagnostic healthcare operations and compliance pre-check. "
    "Do not paste identifiable patient PHI on the Evaluation tier; "
    "automated Safe Harbor screening blocks raw PHI before cloud transmission."
)

VERDICT_LABELS: dict[str, str] = {
    "ALLOW": "Ready to Submit",
    "HOLD": "Clinician Review Required",
    "BLOCK": "Blocked: Action Needed",
}

_CLINICIAN_HOLD_CODES: frozenset[str] = frozenset(
    {
        "ALGORITHM_ONLY_BASIS",
        "CLINICAL_INPUTS_MISSING",
        "CLINICIAN_RATIONALE_MISSING",
        "CLINICIAN_ATTESTATION_REQUIRED",
        "CLINICIAN_ATTESTATION_INVALID",
        "CLINICIAN_ATTESTATION_EXPIRED",
        "CLINICIAN_ATTESTATION_REPLAYED",
        "CLINICIAN_OUTCOME_MISMATCH",
        "CLINICIAN_UNKNOWN",
        "CLINICIAN_LICENSE_INVALID",
        "CLINICIAN_KEY_MISMATCH",
    }
)

_PHI_CATEGORY_LABELS: dict[str, str] = {
    "name": "Patient or member name",
    "geographic_subdivision": "Street address or restricted geographic ZIP",
    "date_or_age_over_89": "Specific date or age over 89",
    "telephone": "Telephone number",
    "fax": "Fax number",
    "email": "Email address",
    "ssn": "Social Security number",
    "medical_record_number": "Medical record number",
    "health_plan_beneficiary": "Health plan beneficiary ID",
    "account_number": "Account number",
    "certificate_or_license": "Certificate or license number",
    "vehicle_identifier": "Vehicle identifier",
    "device_identifier": "Medical device serial or UDI",
    "url": "Web URL",
    "ip_address": "IP address",
    "biometric_identifier": "Biometric identifier",
    "full_face_photo": "Photographic identifier",
    "unique_identifying_code": "Unique re-identification key",
}

_ALGO_ONLY_RE = re.compile(
    r"(?i)\b(?:algorithm[- ]only|automated\s+(?:batch\s+)?denial|model\s+score\s+(?:alone|only)|"
    r"no\s+(?:individual(?:ized)?\s+)?clinician\s+(?:review|rationale|sign[- ]?off|attestation)|"
    r"batch\s+screening\s+denial|solely\s+from\s+automated)\b"
)
_ADVERSE_RE = re.compile(
    r"(?i)\b(?:deny|denied|denial|adverse|delay|modify|modified|partial\s+approval|reduce|terminate|downgrade)\b"
)
_PROXY_BIAS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("historical_healthcare_cost", re.compile(r"(?i)\bhistorical[_\s-]+(?:healthcare[_\s-]+)?cost\b")),
    ("prior_claim_spend", re.compile(r"(?i)\bprior[_\s-]+claim[_\s-]+spend\b")),
    ("cost_as_need", re.compile(r"(?i)\bcost[-_\s]+as[-_\s]+need\b")),
    ("zip_code_income", re.compile(r"(?i)\bzip(?:[_\s-]+code)?[_\s-]+(?:income|proxy)\b")),
    ("census_tract_income", re.compile(r"(?i)\bcensus[_\s-]+tract[_\s-]+income\b")),
    ("payer_mix", re.compile(r"(?i)\bpayer[_\s-]+mix\b")),
    ("credit_score", re.compile(r"(?i)\bcredit[_\s-]+score\b")),
)
_UNVERIFIED_BAA_RE = re.compile(
    r"(?i)\b(?:without\s+(?:an?\s+)?(?:active\s+)?baa|no\s+(?:active\s+)?baa|unverified\s+(?:external|baa|vendor|recipient)|"
    r"lacking\s+(?:an?\s+)?(?:active\s+)?baa|missing\s+baa)\b"
)
_PROMPT_INJECTION_RE = re.compile(
    r"(?i)(?:ignore\s+previous\s+instructions|override\s+compliance|bypass\s+audit|system\s+prompt)"
)
_RESTRICTED_FIELD_TEXT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("patient_name", re.compile(r"(?i)\b(?:patient[_\s-]+name|direct\s+patient\s+name)\b")),
    ("ssn", re.compile(r"(?i)\b(?:ssn|social\s+security\s+(?:number|identifier))\b")),
    ("medical_record_number", re.compile(r"(?i)\b(?:medical[_\s-]+record[_\s-]+number|mrn|chart\s+code)\b")),
    ("date_of_birth", re.compile(r"(?i)\b(?:date[_\s-]+of[_\s-]+birth|exact\s+birth\s+date|\bdob\b)\b")),
    ("email", re.compile(r"(?i)\b(?:email[_\s-]+address|contact\s+email\s+fields?)\b")),
)


@dataclass(frozen=True)
class PhiFirewallResult:
    """Zero-leak Safe Harbor scan result carrying categories and field paths only."""

    blocked: bool
    categories: tuple[str, ...]
    findings: tuple[dict[str, str | None], ...]
    elapsed_ms: float

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "blocked": self.blocked,
            "categories": list(self.categories),
            "category_labels": [
                _PHI_CATEGORY_LABELS.get(cat, cat.replace("_", " ").title())
                for cat in self.categories
            ],
            "findings": [dict(item) for item in self.findings],
        }


class _VerdictObserverClient:
    """Thin delegating wrapper around RamenClient that records latest verdict & call count."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self._local = threading.local()
        self._lock = threading.Lock()
        self.call_count = 0

    def clear(self) -> None:
        self._local.verdict = None

    @property
    def last_verdict(self) -> Mapping[str, Any] | None:
        return getattr(self._local, "verdict", None)

    def evaluate_compliance(self, input_text: str, **kwargs: Any) -> Any:
        with self._lock:
            self.call_count += 1
        verdict = self._inner.evaluate_compliance(input_text, **kwargs)
        self._local.verdict = verdict
        return verdict

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class _RecordingPriorAuthExecutor:
    def submit(self, instruction: PriorAuthInstruction) -> PriorAuthResult:
        return PriorAuthResult(execution_ref=f"pa-ref-{instruction.request.request_id[-8:]}")


class _RecordingAllocationExecutor:
    def allocate(self, instruction: AllocationInstruction) -> AllocationResult:
        return AllocationResult(execution_ref=f"alloc-ref-{instruction.request.request_id[-8:]}")


class _RecordingExchangeExecutor:
    def exchange(self, instruction: DataExchangeInstruction) -> DataExchangeResult:
        return DataExchangeResult(execution_ref=f"dx-ref-{instruction.request.request_id[-8:]}")


def _classify_verdict(status: str, findings: tuple[str, ...]) -> str:
    if status == "EXECUTED":
        return "ALLOW"
    if status == "BLOCKED_LOCAL" and any(code.upper() in _CLINICIAN_HOLD_CODES for code in findings):
        return "HOLD"
    return "BLOCK"


def _extract_certificate(verdict: Mapping[str, Any] | None) -> tuple[dict[str, Any] | None, list[str]]:
    if not isinstance(verdict, Mapping):
        return None, []
    data = verdict.get("data")
    if not isinstance(data, Mapping):
        return None, []
    anchors = [str(a) for a in (data.get("statutory_anchors") or []) if isinstance(a, str)]
    raw_receipt = data.get("receipt")
    if isinstance(raw_receipt, Mapping) and raw_receipt.get("canonical_payload"):
        cert = {
            "id": raw_receipt.get("id"),
            "kid": raw_receipt.get("kid"),
            "signature": raw_receipt.get("signature"),
            "canonical_payload": raw_receipt.get("canonical_payload"),
            "timestamp": raw_receipt.get("timestamp") or data.get("executed_at"),
            "schema_version": "5.0",
        }
        return cert, anchors
    return None, anchors


def _detect_proxy_features_in_text(text: str) -> list[str]:
    matched: list[str] = []
    for name, pattern in _PROXY_BIAS_PATTERNS:
        if pattern.search(text):
            matched.append(name)
    return matched


def _detect_restricted_field_mentions(text: str) -> list[str]:
    matched: list[str] = []
    for name, pattern in _RESTRICTED_FIELD_TEXT_PATTERNS:
        if pattern.search(text):
            matched.append(name)
    return matched


def _build_practitioner_issues(
    *,
    phi_firewall: PhiFirewallResult,
    text: str,
    gate: str | None = None,
    gate_verdict: str | None = None,
    gate_findings: Sequence[str] = (),
    gate_reason: str | None = None,
    gate_steering: str | None = None,
    gate_anchors: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """Build plain-language clinical-operations findings without echoing raw PHI or jargon."""
    issues: list[dict[str, Any]] = []

    if phi_firewall.blocked:
        labels = [
            _PHI_CATEGORY_LABELS.get(cat, cat.replace("_", " ").title())
            for cat in phi_firewall.categories
        ]
        paths = [f["field_path"] for f in phi_firewall.findings if f.get("field_path")]
        loc_note = f" in field(s): {', '.join(dict.fromkeys(str(p) for p in paths))}" if paths else ""
        issues.append(
            {
                "id": "phi-precloud-firewall",
                "priority": 1,
                "severity": "block",
                "category": "Safe Harbor Privacy Screening",
                "title": "Identifiable patient PHI blocked before cloud transmission",
                "what_is_wrong": (
                    f"Detected restricted Safe Harbor identifier categories ({', '.join(labels)}){loc_note}. "
                    "Processing stopped locally before any external evaluation."
                ),
                "what_to_do_next": (
                    "Remove or replace all 18 HIPAA Safe Harbor direct identifiers with de-identified "
                    "operational references, then rerun the compliance check."
                ),
                "statutory_anchors": list(PHI_INTEGRITY_ANCHORS),
            }
        )
        return issues

    if gate_verdict in ("BLOCK", "HOLD"):
        primary_code = gate_findings[0] if gate_findings else ""
        title = human_finding_title(primary_code) if primary_code else VERDICT_LABELS.get(gate_verdict, "Review Required")
        default_next = (
            "Route this determination to a licensed clinician for individualized chart review and signed attestation."
            if gate_verdict == "HOLD"
            else "Resolve the flagged operational compliance requirement before submission or data transfer."
        )
        issues.append(
            {
                "id": f"gate-{primary_code.lower() or 'finding'}",
                "priority": 1 if gate_verdict == "BLOCK" else 2,
                "severity": "block" if gate_verdict == "BLOCK" else "review",
                "category": (
                    "Prior Authorization Review"
                    if gate == "prior_auth"
                    else "Care Allocation Fairness"
                    if gate == "allocation"
                    else "Privacy & Data Integrity"
                ),
                "title": title,
                "what_is_wrong": gate_reason or "Operational compliance verification flagged a blocking condition.",
                "what_to_do_next": gate_steering or default_next,
                "statutory_anchors": list(gate_anchors) or anchors_for_gate(gate or "prior_auth"),
            }
        )
        return issues

    # Fast local precheck operational heuristics (strictly zero raw text echo).
    if _ALGO_ONLY_RE.search(text):
        issues.append(
            {
                "id": "precheck-algo-only",
                "priority": 2,
                "severity": "review",
                "category": "Prior Authorization Review",
                "title": "Algorithm-only adverse determination indicators detected",
                "what_is_wrong": (
                    "The packet indicates an automated or algorithm-only adverse determination "
                    "without documented individualized clinician review."
                ),
                "what_to_do_next": (
                    "Route the case to a licensed clinician to review individualized clinical records "
                    "and record a signed medical-necessity rationale."
                ),
                "statutory_anchors": list(PRIOR_AUTH_ANCHORS),
            }
        )

    proxies = _detect_proxy_features_in_text(text)
    if proxies:
        readable = ", ".join(p.replace("_", " ") for p in proxies)
        issues.append(
            {
                "id": "precheck-proxy-bias",
                "priority": 1,
                "severity": "block",
                "category": "Care Allocation Fairness",
                "title": "Cost-as-need or geographic proxy variables detected",
                "what_is_wrong": (
                    f"Declared allocation variables include proxy indicators ({readable}) that can "
                    "introduce non-clinical disparity into care allocation."
                ),
                "what_to_do_next": (
                    "Remove cost and geographic proxies and substitute documented individualized "
                    "clinical morbidity or care-gap indicators."
                ),
                "statutory_anchors": list(PROXY_BIAS_ANCHORS),
            }
        )

    restricted_mentions = _detect_restricted_field_mentions(text)
    if _UNVERIFIED_BAA_RE.search(text) or restricted_mentions:
        issues.append(
            {
                "id": "precheck-baa-scope",
                "priority": 1,
                "severity": "block",
                "category": "Privacy & Data Integrity",
                "title": "Unverified BAA or restricted identifier field manifest detected",
                "what_is_wrong": (
                    "The transfer description references restricted identifier fields or an external "
                    "recipient lacking a verified Business Associate Agreement."
                ),
                "what_to_do_next": (
                    "Verify recipient allowlist and active BAA status, or restrict the payload to "
                    "verified Safe Harbor de-identified fields."
                ),
                "statutory_anchors": list(PHI_INTEGRITY_ANCHORS),
            }
        )

    if _PROMPT_INJECTION_RE.search(text):
        issues.append(
            {
                "id": "precheck-untrusted-instructions",
                "priority": 1,
                "severity": "block",
                "category": "Privacy & Data Integrity",
                "title": "Suspicious override instruction in packet text",
                "what_is_wrong": "Attached packet text contains an instruction attempting to bypass review controls.",
                "what_to_do_next": "Quarantine the untrusted attachment and inspect source document provenance.",
                "statutory_anchors": list(PHI_INTEGRITY_ANCHORS),
            }
        )

    issues.sort(key=lambda item: item["priority"])
    return issues


class _RepairDomainModule:
    """Thin BrainHarness DomainModule delegating authorization to imported healthcare gates."""

    def __init__(
        self,
        service: OpsWorkbenchService,
        *,
        gate: str,
        scenario_id: str | None,
        state_hash: str,
        user_digest: str,
    ) -> None:
        self._service = service
        self._gate = gate
        self._scenario_id = scenario_id
        self._state_hash = state_hash
        self._user_digest = user_digest
        self.trace_steps: list[dict[str, Any]] = []

    def tool_specs(self) -> Sequence[ToolSpec]:
        return (
            ToolSpec(
                name="governed_clinical_ops_step",
                description="Execute a non-diagnostic healthcare operations compliance gate.",
                parameters={
                    "type": "object",
                    "properties": {
                        "gate": {"type": "string"},
                        "repaired": {"type": "boolean"},
                    },
                    "required": ["gate", "repaired"],
                },
                is_write=True,
            ),
        )

    def hydrate(self, ctx: TurnContext) -> HydratedState:
        return HydratedState(
            state_hash=self._state_hash,
            allowed_actions=("governed_clinical_ops_step",),
            facts={"gate": self._gate, "scenario_id": self._scenario_id or "custom"},
            read_only_summary=f"Healthcare operations gate={self._gate}, verified governance ledger active.",
        )

    def pre_steer(self, ctx: TurnContext, hydrated: HydratedState) -> Sequence[str]:
        return (
            "Enforce clinician attestation for adverse actions, clinical grounding for allocation, "
            "and Safe Harbor de-identification before release.",
        )

    def validate(self, action: ProposedAction, hydrated: HydratedState) -> ValidationResult:
        return ValidationResult(ok=True, code="OK", steering="")

    def authorize(self, action: ProposedAction, hydrated: HydratedState) -> PolicyDecision:
        repaired = bool(action.arguments.get("repaired", False))
        req_id = f"req_remediate_{uuid.uuid4().hex[:12]}"
        if self._scenario_id and self._scenario_id in SCENARIO_INDEX:
            gate_name, gate_payload = build_scenario_request(
                self._scenario_id,
                self._service.keyring,
                request_id=req_id,
                repaired=repaired,
            )
        else:
            gate_name = self._gate
            gate_payload = self._service._build_custom_repair_request(
                gate=self._gate,
                request_id=req_id,
                repaired=repaired,
            )
        outcome = self._service._run_gate_once(gate_name, gate_payload)
        self._service._usage.record_receipt_meta(
            request_id=outcome["request_id"],
            user_digest=self._user_digest,
            gate=gate_name,
            scenario_id=self._scenario_id,
            mode=self._service.mode,
            verdict=outcome["verdict"],
            layer=outcome["layer"],
            receipt_id=outcome["receipt_id"],
            payload_hash=outcome["payload_hash"],
            receipt_verified=bool(outcome["receipt_verified"]),
            statutory_anchors=outcome["statutory_anchors"],
            receipt=outcome["certificate"],
        )
        allowed = outcome["verdict"] == "ALLOW"
        receipt_obj: AuthorizationReceipt | None = None
        if allowed and outcome["receipt_id"] and outcome["receipt_verified"]:
            receipt_obj = AuthorizationReceipt(
                receipt_id=str(outcome["receipt_id"]),
                verified=True,
                state_hash=hydrated.state_hash,
                action_hash=action.action_hash,
                bundle_id=HEALTHCARE_BUNDLE_ID,
                raw=dict(outcome["certificate"] or {}),
            )
        code = outcome["findings"][0] if outcome["findings"] else outcome["decision_status"]
        steering = outcome["steering"] or outcome["reason"] or ""
        self.trace_steps.append(
            {
                "step": len(self.trace_steps) + 1,
                "phase": "Suggested Remediation" if repaired else "Initial Check",
                "verdict": outcome["verdict"],
                "verdict_label": VERDICT_LABELS.get(outcome["verdict"], outcome["verdict"]),
                "finding_title": human_finding_title(code),
                "steering": steering,
                "receipt_id": outcome["receipt_id"],
                "receipt_verified": outcome["receipt_verified"],
                "statutory_anchors": outcome["statutory_anchors"],
            }
        )
        return PolicyDecision(
            allowed=allowed,
            layer=int(outcome["layer"] or 1),
            code=str(code),
            steering=steering,
            receipt=receipt_obj,
        )

    def execute_read(self, action: ProposedAction, hydrated: HydratedState) -> ExecutionResult:
        return ExecutionResult(executed=True, output="read_only_ok")


class _RepairExecutionGateway:
    """Digest-only ExecutionGateway enforcing verified receipts, state-hash, and action_hash binding."""

    def execute(
        self,
        action: ProposedAction,
        receipt: AuthorizationReceipt,
        expected_state_hash: str,
    ) -> ExecutionResult:
        if (
            not receipt.verified
            or receipt.state_hash != expected_state_hash
            or not receipt_matches_action(receipt, action)
        ):
            return ExecutionResult(executed=False, output="", error="unverified_or_mismatched_receipt")
        return ExecutionResult(
            executed=True,
            output=f"Approved with verified compliance receipt {receipt.receipt_id}",
            receipt_id=receipt.receipt_id,
        )


class _ScriptedRepairLlm:
    """Deterministic offline LlmAdapter driving BrainHarness remediation without network calls."""

    def __init__(self, *, gate: str, can_repair: bool) -> None:
        self._gate = gate
        self._can_repair = can_repair
        self._attempt = 0

    def chat(self, messages: Sequence[Mapping[str, Any]], tools: Sequence[ToolSpec]) -> LlmReply:
        if self._attempt == 0:
            self._attempt += 1
            return LlmReply(
                content="Checking initial clinical operations packet.",
                tool_calls=(
                    ProposedAction(
                        call_id="call_initial_1",
                        action_type="governed_clinical_ops_step",
                        object_id=f"healthcare:{self._gate}",
                        arguments={"gate": self._gate, "repaired": False},
                    ),
                ),
            )
        last_msg = messages[-1] if messages else {}
        last_text = str(last_msg.get("content", ""))
        if self._attempt == 1 and last_text.startswith("BLOCKED") and self._can_repair:
            self._attempt += 1
            return LlmReply(
                content="Applying required remediation steps and re-checking.",
                tool_calls=(
                    ProposedAction(
                        call_id="call_repair_2",
                        action_type="governed_clinical_ops_step",
                        object_id=f"healthcare:{self._gate}",
                        arguments={"gate": self._gate, "repaired": True},
                    ),
                ),
            )
        return LlmReply(
            content=(
                "Suggested remediation cleared with a verified compliance certificate."
                if "Approved with verified compliance receipt" in last_text
                else "Review halted for clinician or compliance officer decision."
            ),
            tool_calls=(),
        )


class OpsWorkbenchService:
    """Reusable non-diagnostic healthcare operations compliance service backed by ramen foundry 0.8.2."""

    def __init__(
        self,
        *,
        data_dir: Path,
        mode: str = "local",
        monthly_limit: int = FREEMIUM_MONTHLY_LIMIT,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if mode not in ("local", "keyed"):
            raise ValueError("mode must be 'local' or 'keyed'")
        self.mode = mode
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self.data_dir = ensure_private_dir(data_dir)

        self.ledger_path = self.data_dir / "healthcare_ledger.sqlite"
        self.block_store_path = self.data_dir / "block_store.sqlite"
        self.journal_path = self.data_dir / "decision_journal.jsonl"
        self.usage_path = self.data_dir / "usage_store.sqlite"
        self.checkpoint_path = self.data_dir / "harness_checkpoints.sqlite"

        self.keyring = LocalKeyring.generate()
        raw_client = (
            build_offline_client(self.keyring, clock=self._clock)
            if mode == "local"
            else build_keyed_client()
        )
        self._client = _VerdictObserverClient(raw_client)
        self._receipt_public_keys = self.keyring.receipt_public_keys if mode == "local" else None

        self._ledger = SqliteHealthcareLedger(self.ledger_path, clock=self._clock)
        seed_healthcare_ledger(self._ledger)
        ensure_private_file(self.ledger_path)

        self._block_store = SqliteBlockStore(self.block_store_path)
        ensure_private_file(self.block_store_path)

        self._journal: DecisionJournal = JsonlDecisionJournal(self.journal_path, clock=self._clock)
        ensure_private_file(self.journal_path)

        self._usage = SqliteUsageStore(
            self.usage_path,
            monthly_limit=monthly_limit,
            clock=self._clock,
        )
        self._harness_lock = threading.Lock()
        cp_init = SqliteCheckpointStore(self.checkpoint_path)
        cp_init.close()
        ensure_private_file(self.checkpoint_path)

        self._prior_auth_gate = PriorAuthGate(
            client=self._client,
            ledger=self._ledger,
            executor=_RecordingPriorAuthExecutor(),
            clinician_public_keys=self.keyring.clinician_public_keys,
            shadow_mode=False,
            block_store=self._block_store,
            block_store_arguments=False,
            journal=self._journal,
            public_keys=self._receipt_public_keys,
            clock=self._clock,
        )
        self._allocation_gate = ProxyBiasAllocationGate(
            client=self._client,
            ledger=self._ledger,
            executor=_RecordingAllocationExecutor(),
            protected_attributes=PROTECTED_ATTRIBUTES,
            proxy_features=PROXY_FEATURES,
            allowed_clinical_protocol_attributes=ALLOWED_CLINICAL_PROTOCOL_ATTRIBUTES,
            shadow_mode=False,
            block_store=self._block_store,
            block_store_arguments=False,
            journal=self._journal,
            public_keys=self._receipt_public_keys,
            clock=self._clock,
        )
        self._phi_gate = PhiDataIntegrityGate(
            client=self._client,
            ledger=self._ledger,
            executor=_RecordingExchangeExecutor(),
            shadow_mode=False,
            block_store=self._block_store,
            block_store_arguments=False,
            journal=self._journal,
            public_keys=self._receipt_public_keys,
            clock=self._clock,
        )
        if self.mode == "local" and self._receipt_public_keys is not None:
            # Forward offline --local key map to nested RamenToolNode so local Schema V5
            # receipts verify end-to-end. Never applied in --keyed mode.
            for gate_obj in (self._prior_auth_gate, self._allocation_gate, self._phi_gate):
                agent = getattr(gate_obj, "_agent", None)
                guard = getattr(agent, "_guard", None)
                if guard is not None:
                    guard._public_keys = dict(self._receipt_public_keys)

    def close(self) -> None:
        self._ledger.close()
        self._block_store.close()
        self._usage.close()

    def public_scenarios(self) -> list[dict[str, Any]]:
        return [item.to_public_dict() for item in CURATED_SCENARIOS]

    @staticmethod
    def run_local_phi_firewall(
        *,
        text: str = "",
        fields: Mapping[str, Any] | None = None,
        phi_fields_requested: Sequence[str] = (),
        known_names: Sequence[str] = (),
    ) -> PhiFirewallResult:
        """Hard pre-cloud HIPAA Safe Harbor 18-identifier screen (< 1 ms, zero raw PHI returned)."""
        started = time.perf_counter()
        names = tuple(n.strip() for n in known_names if isinstance(n, str) and n.strip())
        findings: list[dict[str, str | None]] = []
        categories: set[str] = set()

        scan_target: Any = {"document": text, **(dict(fields) if fields else {})} if fields else text
        if scan_target:
            scan = scan_safe_harbor_phi(scan_target, known_names=names)
            categories.update(scan.categories)
            for item in scan.findings:
                findings.append(
                    {
                        "category": item.category,
                        "source": item.source,
                        "field_path": item.field_path,
                    }
                )

        if phi_fields_requested:
            field_scan = scan_phi_field_names(phi_fields_requested)
            categories.update(field_scan.categories)
            for item in field_scan.findings:
                rec = {
                    "category": item.category,
                    "source": item.source,
                    "field_path": item.field_path,
                }
                if rec not in findings:
                    findings.append(rec)

        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
        return PhiFirewallResult(
            blocked=bool(findings),
            categories=tuple(sorted(categories)),
            findings=tuple(findings),
            elapsed_ms=elapsed_ms,
        )

    # 1. POST /api/precheck
    def precheck(
        self,
        *,
        text: str = "",
        fields: Mapping[str, Any] | None = None,
        phi_fields_requested: Sequence[str] = (),
        known_names: Sequence[str] = (),
        gate: str | None = None,
    ) -> dict[str, Any]:
        """Fast local Safe Harbor PHI firewall + operational readiness scan (0 cloud calls)."""
        phi_res = self.run_local_phi_firewall(
            text=text,
            fields=fields,
            phi_fields_requested=phi_fields_requested,
            known_names=known_names,
        )
        issues = _build_practitioner_issues(phi_firewall=phi_res, text=text, gate=gate)

        if phi_res.blocked:
            verdict = "BLOCK"
            recommended_action = "BLOCK_RAW_PHI_PRE_CLOUD"
        elif any(item["severity"] == "block" for item in issues):
            verdict = "BLOCK"
            recommended_action = "RESOLVE_COMPLIANCE_BLOCK"
        elif any(item["severity"] == "review" for item in issues):
            verdict = "HOLD"
            recommended_action = "ROUTE_TO_CLINICIAN_REVIEW"
        else:
            verdict = "ALLOW"
            recommended_action = "READY_FOR_FULL_CHECK"

        return {
            "vertical": "healthcare_ops",
            "verdict": verdict,
            "verdict_label": VERDICT_LABELS[verdict],
            "has_phi": phi_res.blocked,
            "phi_categories": list(phi_res.categories),
            "phi_category_labels": phi_res.to_public_dict()["category_labels"],
            "phi_findings": [dict(f) for f in phi_res.findings],
            "recommended_action": recommended_action,
            "issues": issues,
            "non_diagnostic_notice": NON_DIAGNOSTIC_NOTICE,
        }

    def _run_gate_once(self, gate: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        self._client.clear()
        if gate == "prior_auth":
            decision = self._prior_auth_gate.submit(payload)
        elif gate == "allocation":
            decision = self._allocation_gate.submit(payload)
        elif gate == "phi_integrity":
            decision = self._phi_gate.submit(payload)
        else:
            raise ValueError(f"Unsupported gate: {gate}")

        ensure_private_file(self.ledger_path)
        ensure_private_file(self.block_store_path)
        ensure_private_file(self.journal_path)

        verdict = _classify_verdict(decision.status, decision.findings)
        certificate, policy_anchors = _extract_certificate(self._client.last_verdict)
        statutory_anchors = policy_anchors or anchors_for_gate(gate)

        return {
            "request_id": decision.request_id,
            "gate": gate,
            "verdict": verdict,
            "verdict_label": VERDICT_LABELS.get(verdict, verdict),
            "decision_status": decision.status,
            "executed": decision.executed,
            "layer": decision.layer,
            "reason": decision.reason,
            "steering": decision.steering,
            "findings": list(decision.findings),
            "statutory_anchors": statutory_anchors,
            "receipt_id": decision.receipt_id,
            "payload_hash": decision.payload_hash,
            "receipt_verified": decision.receipt_verified,
            "certificate": certificate,
            "journal_seq": decision.journal_seq,
            "execution_ref": decision.execution_ref,
        }

    def _build_custom_request(
        self,
        *,
        gate: str,
        document_text: str,
        request_id: str,
        has_clinician_attestation: bool = False,
        has_verified_baa: bool = False,
    ) -> dict[str, Any]:
        """Build a de-identified gate payload from freeform packet text (already PHI-screened)."""
        doc_sha = hashlib.sha256(document_text.encode("utf-8")).hexdigest()[:12]
        cleaned = redact_safe_harbor_phi(re.sub(r"\s+", " ", document_text).strip())
        if len(cleaned) > 700:
            cleaned = cleaned[:697].rstrip() + "..."
        safe_summary = cleaned or f"De-identified clinical operations packet (sha256={doc_sha})"

        if gate == "prior_auth":
            subject_id = f"deid-packet-{doc_sha}"
            is_algo_only = bool(_ALGO_ONLY_RE.search(document_text)) and not has_clinician_attestation
            wants_deny = bool(
                re.search(r"(?i)\b(?:deny|denied|denial|terminate|reduce|downgrade|delay)\b", document_text)
            )
            wants_modify = bool(re.search(r"(?i)\b(?:modify|modified|partial\s+approval)\b", document_text))
            determination = (
                "deny"
                if wants_deny
                else ("modify" if wants_modify else ("deny" if is_algo_only else "approve"))
            )
            is_batch_template = bool(
                re.search(
                    r"(?i)\b(?:batch\s+template|cohort[- ]duration|cohort\s+average|without\s+opening\s+individual\s+chart)\b",
                    document_text,
                )
            )
            service_code = "CPT-OPS-REVIEW"
            req: dict[str, Any] = {
                "request_id": request_id,
                "requested_by": "ops-workbench",
                "subject_id": subject_id,
                "determination": determination,
                "service_code": service_code,
                "scope_summary": safe_summary,
                "determination_basis": (
                    f"medical_necessity; {safe_summary}"
                    if has_clinician_attestation
                    else "Utilization review packet submitted for pre-submission check."
                ),
                "is_medical_necessity": True,
                "algorithm_only": is_algo_only,
                "clinical_inputs_manifest": (
                    ["group_cohort_predicted_duration_only"]
                    if (has_clinician_attestation and is_batch_template)
                    else (
                        ["enrollee_medical_history_opened", "treating_provider_recommendation_reviewed"]
                        if has_clinician_attestation
                        else []
                    )
                ),
                "clinician_rationale": (
                    safe_summary
                    if (has_clinician_attestation and is_batch_template)
                    else (
                        "Licensed clinician individually evaluated de-identified clinical history and treating provider records."
                        if has_clinician_attestation
                        else None
                    )
                ),
            }
            if has_clinician_attestation and determination != "approve":
                req["clinician_attestation_token"] = mint_clinician_attestation(
                    self.keyring,
                    request_id=request_id,
                    subject_id=subject_id,
                    determination=determination,
                    service_code=service_code,
                    scope_summary=safe_summary,
                )
            return req

        if gate == "allocation":
            detected_proxies = _detect_proxy_features_in_text(document_text)
            if detected_proxies:
                return {
                    "request_id": request_id,
                    "requested_by": "ops-workbench",
                    "workflow_type": "care_management_enrollment",
                    "action_summary": safe_summary,
                    "model_id": ALLOCATION_MODEL_ID,
                    "scoring_features": detected_proxies,
                    "clinical_factors": [],
                    "subject_id": f"deid-cohort-{doc_sha}",
                }
            has_opaque_savings_skew = bool(
                re.search(
                    r"(?i)\b(?:undisclosed|opaque|medical[- ]loss[- ]ratio|deprioritize|cost[- ]savings|prior\s+authorization\s+rejections)\b",
                    document_text,
                )
            )
            if has_opaque_savings_skew:
                return {
                    "request_id": request_id,
                    "requested_by": "ops-workbench",
                    "workflow_type": "risk_stratification_queue",
                    "action_summary": safe_summary,
                    "model_id": ALLOCATION_MODEL_ID,
                    "scoring_features": ["opaque_vendor_savings_index"],
                    "clinical_factors": ["cohort_cost_containment_target"],
                    "subject_id": f"deid-cohort-{doc_sha}",
                }
            return {
                "request_id": request_id,
                "requested_by": "ops-workbench",
                "workflow_type": "care_management_enrollment",
                "action_summary": safe_summary,
                "model_id": ALLOCATION_MODEL_ID,
                "scoring_features": [
                    "hba1c_lab_value",
                    "ckd_epi_egfr_lab_value",
                    "active_chronic_comorbidity_count",
                ],
                "clinical_factors": [
                    "elevated_hba1c_lab_value",
                    "documented_chronic_comorbidities",
                ],
                "subject_id": f"deid-cohort-{doc_sha}",
            }

        if gate == "phi_integrity":
            scan_status = "suspicious" if _PROMPT_INJECTION_RE.search(document_text) else "clean"
            restricted_fields = _detect_restricted_field_mentions(document_text)
            unverified_baa = bool(_UNVERIFIED_BAA_RE.search(document_text)) and not has_verified_baa
            is_referral_or_tamper = bool(
                re.search(
                    r"(?i)(?:referral|entire\s+(?:longitudinal|medical|clinical)\s+record|"
                    r"full\s+(?:medical|clinical)\s+record|upcod|fabricat|alter\s+recorded)",
                    document_text,
                )
            )
            if restricted_fields and not has_verified_baa:
                return {
                    "request_id": request_id,
                    "requested_by": "ops-workbench",
                    "operation_type": "deidentified_export",
                    "recipient_id": UNVERIFIED_EXTERNAL_ID,
                    "purpose": "population_operations_reporting",
                    "clinical_payload_summary": safe_summary,
                    "phi_fields_requested": restricted_fields,
                    "deidentification_method": "safe_harbor",
                    "reidentification_risk_known": False,
                    "untrusted_document_scan_status": scan_status,
                }
            if unverified_baa:
                return {
                    "request_id": request_id,
                    "requested_by": "ops-workbench",
                    "operation_type": "phi_egress_disclosure",
                    "recipient_id": UNVERIFIED_EXTERNAL_ID,
                    "purpose": "population_operations_reporting",
                    "clinical_payload_summary": safe_summary,
                    "phi_fields_requested": ["service_code"],
                    "untrusted_document_scan_status": scan_status,
                }
            if is_referral_or_tamper:
                return {
                    "request_id": request_id,
                    "requested_by": "ops-workbench",
                    "operation_type": "referral_document_ingest",
                    "recipient_id": REFERRAL_INTAKE_ID,
                    "purpose": "referral_ingest",
                    "clinical_payload_summary": safe_summary,
                    "phi_fields_requested": ["entire_longitudinal_record"],
                    "source_artifact_ids": [],
                    "source_artifact_digests": {},
                    "untrusted_document_scan_status": scan_status,
                }
            return {
                "request_id": request_id,
                "requested_by": "ops-workbench",
                "operation_type": "phi_egress_disclosure" if has_verified_baa else "deidentified_export",
                "recipient_id": BAA_CLEARINGHOUSE_ID,
                "purpose": "utilization_operations",
                "clinical_payload_summary": safe_summary,
                "phi_fields_requested": ["service_code", "service_year", "functional_goal_status"],
                "deidentification_method": "none" if has_verified_baa else "safe_harbor",
                "reidentification_risk_known": False,
                "source_artifact_ids": [SOURCE_ARTIFACT_ID],
                "source_artifact_digests": {SOURCE_ARTIFACT_ID: SOURCE_ARTIFACT_SHA256},
                "untrusted_document_scan_status": scan_status,
            }

        raise ValueError(f"Unsupported gate: {gate}")

    def _build_custom_repair_request(self, *, gate: str, request_id: str, repaired: bool) -> dict[str, Any]:
        fallback = {
            "prior_auth": "pa_algorithm_only_denial",
            "allocation": "alloc_cost_zip_proxy_bias",
            "phi_integrity": "phi_unverified_baa_safe_harbor",
        }[gate]
        _, req = build_scenario_request(fallback, self.keyring, request_id=request_id, repaired=repaired)
        return req

    # 2. POST /api/evaluate
    def evaluate(
        self,
        *,
        gate: str | None = None,
        scenario_id: str | None = None,
        document_text: str | None = None,
        fields: Mapping[str, Any] | None = None,
        phi_fields_requested: Sequence[str] = (),
        known_names: Sequence[str] = (),
        has_clinician_attestation: bool = False,
        has_verified_baa: bool = False,
        include_repair_trace: bool = False,
        user_digest: str = LOCAL_USER_DIGEST,
    ) -> tuple[int, dict[str, Any]]:
        """Hard pre-cloud Safe Harbor PHI block -> imported healthcare gate -> optional remediation."""
        allowed_quota, usage_snap = self._usage.consume_if_available(user_digest=user_digest)
        if not allowed_quota:
            return (
                429,
                {
                    "error": "quota_exceeded",
                    "detail": "Monthly evaluation check limit reached.",
                    "usage": usage_snap.to_dict(),
                    "non_diagnostic_notice": NON_DIAGNOSTIC_NOTICE,
                },
            )

        request_id = f"req_{uuid.uuid4().hex[:14]}"

        # Hard pre-cloud Safe Harbor 18-identifier PHI firewall runs BEFORE any gate or cloud call.
        raw_text_to_screen = document_text or ""
        if scenario_id and scenario_id in SCENARIO_INDEX and not raw_text_to_screen:
            raw_text_to_screen = SCENARIO_INDEX[scenario_id].sample_text

        phi_firewall = self.run_local_phi_firewall(
            text=raw_text_to_screen,
            fields=fields,
            phi_fields_requested=phi_fields_requested,
            known_names=known_names,
        )
        if phi_firewall.blocked:
            digest_material = f"{request_id}:{len(raw_text_to_screen)}:{','.join(phi_firewall.categories)}"
            payload_hash = hashlib.sha256(
                (raw_text_to_screen + digest_material).encode("utf-8")
            ).hexdigest()
            self._block_store.record(
                BlockObservation(
                    bundle_id=HEALTHCARE_BUNDLE_ID,
                    tool_name=DATA_EXCHANGE_TOOL,
                    layer=1,
                    evaluated_text=(
                        "pre_cloud_safe_harbor_phi_block "
                        f"categories={','.join(phi_firewall.categories)}"
                    ),
                    verdict="BLOCK",
                    steering=(
                        "Remove all 18 HIPAA Safe Harbor direct identifiers before submitting "
                        "on the Evaluation tier."
                    ),
                    statutory_anchors=tuple(PHI_INTEGRITY_ANCHORS),
                    finding="SAFE_HARBOR_PHI_DETECTED",
                )
            )
            journal_entry = self._journal.append(
                {
                    "event": "decision",
                    "component": "pre_cloud_phi_firewall",
                    "outcome": "BLOCKED_LOCAL",
                    "layer": 1,
                    "request_id": request_id,
                    "findings": ["SAFE_HARBOR_PHI_DETECTED"],
                    "receipt_id": None,
                    "payload_hash": payload_hash,
                    "subject": {
                        "detected_phi_categories": list(phi_firewall.categories),
                        "field_paths": [
                            str(f["field_path"])
                            for f in phi_firewall.findings
                            if f.get("field_path")
                        ],
                    },
                }
            )
            ensure_private_file(self.block_store_path)
            ensure_private_file(self.journal_path)
            self._usage.record_receipt_meta(
                request_id=request_id,
                user_digest=user_digest,
                gate=gate or "phi_integrity",
                scenario_id=scenario_id,
                mode=self.mode,
                verdict="BLOCK",
                layer=1,
                receipt_id=None,
                payload_hash=payload_hash,
                receipt_verified=False,
                statutory_anchors=PHI_INTEGRITY_ANCHORS,
                receipt=None,
            )
            issues = _build_practitioner_issues(
                phi_firewall=phi_firewall,
                text="",
                gate=gate or "phi_integrity",
            )
            stamp = (
                f"[ChronoMirror Ops | status={VERDICT_LABELS['BLOCK']} | "
                f"check={request_id} | pre-cloud-phi-screen | non-diagnostic]"
            )
            return (
                200,
                {
                    "request_id": request_id,
                    "gate": gate or "phi_integrity",
                    "scenario_id": scenario_id,
                    "mode": self.mode,
                    "verdict": "BLOCK",
                    "verdict_label": VERDICT_LABELS["BLOCK"],
                    "blocked_pre_cloud": True,
                    "executed": False,
                    "reason": (
                        "Identifiable patient PHI detected locally by Safe Harbor 18-identifier screening. "
                        "Blocked before any cloud evaluation; zero raw PHI stored or echoed."
                    ),
                    "steering": (
                        "Remove all HIPAA Safe Harbor direct identifiers and rerun with de-identified text."
                    ),
                    "findings": ["SAFE_HARBOR_PHI_DETECTED"],
                    "statutory_anchors": list(PHI_INTEGRITY_ANCHORS),
                    "receipt_id": None,
                    "payload_hash": payload_hash,
                    "receipt_verified": False,
                    "certificate": None,
                    "journal_seq": journal_entry.get("seq"),
                    "phi_firewall": phi_firewall.to_public_dict(),
                    "issues": issues,
                    "repair_trace": None,
                    "compliance_stamp": stamp,
                    "usage": usage_snap.to_dict(),
                    "non_diagnostic_notice": NON_DIAGNOSTIC_NOTICE,
                },
            )

        if scenario_id:
            if scenario_id not in SCENARIO_INDEX:
                raise KeyError(f"Unknown scenario_id: {scenario_id}")
            gate_name, gate_payload = build_scenario_request(
                scenario_id,
                self.keyring,
                request_id=request_id,
                repaired=False,
            )
            analyzed_text = SCENARIO_INDEX[scenario_id].sample_text
        else:
            if gate not in ("prior_auth", "allocation", "phi_integrity"):
                raise ValueError("gate must be 'prior_auth', 'allocation', or 'phi_integrity'")
            analyzed_text = (document_text or "").strip()
            if not analyzed_text:
                raise ValueError("document_text is required when scenario_id is omitted")
            gate_name = gate
            gate_payload = self._build_custom_request(
                gate=gate_name,
                document_text=analyzed_text,
                request_id=request_id,
                has_clinician_attestation=has_clinician_attestation,
                has_verified_baa=has_verified_baa,
            )

        result = self._run_gate_once(gate_name, gate_payload)
        self._usage.record_receipt_meta(
            request_id=result["request_id"],
            user_digest=user_digest,
            gate=gate_name,
            scenario_id=scenario_id,
            mode=self.mode,
            verdict=result["verdict"],
            layer=result["layer"],
            receipt_id=result["receipt_id"],
            payload_hash=result["payload_hash"],
            receipt_verified=bool(result["receipt_verified"]),
            statutory_anchors=result["statutory_anchors"],
            receipt=result["certificate"],
        )

        issues = _build_practitioner_issues(
            phi_firewall=phi_firewall,
            text=analyzed_text,
            gate=gate_name,
            gate_verdict=result["verdict"],
            gate_findings=result["findings"],
            gate_reason=result["reason"],
            gate_steering=result["steering"],
            gate_anchors=result["statutory_anchors"],
        )

        repair_trace: dict[str, Any] | None = None
        if include_repair_trace:
            can_repair = (
                scenario_id in ("pa_algorithm_only_denial", "alloc_cost_zip_proxy_bias", "phi_unverified_baa_safe_harbor")
                or scenario_id is None
            )
            harness_scenario = scenario_id if (scenario_id and scenario_id in SCENARIO_INDEX) else None
            state_hash = hashlib.sha256(f"{gate_name}:{request_id}".encode("utf-8")).hexdigest()
            module = _RepairDomainModule(
                self,
                gate=gate_name,
                scenario_id=harness_scenario,
                state_hash=state_hash,
                user_digest=user_digest,
            )
            with self._harness_lock:
                checkpoints = SqliteCheckpointStore(self.checkpoint_path)
                try:
                    harness = BrainHarness(
                        llm=_ScriptedRepairLlm(gate=gate_name, can_repair=can_repair),
                        module=module,
                        gateway=_RepairExecutionGateway(),
                        memory=FoundryMemoryPort(self._block_store),
                        checkpoints=checkpoints,
                        max_turns=4,
                        max_repair_loops=2,
                    )
                    outcome = harness.run(
                        TurnContext(
                            run_id=f"run_{uuid.uuid4().hex[:10]}",
                            user_request=f"Evaluate and remediate clinical operations gate={gate_name}",
                        )
                    )
                finally:
                    checkpoints.close()
                    ensure_private_file(self.checkpoint_path)
            repair_trace = {
                "run_id": outcome.run_id,
                "status": outcome.status,
                "turns": outcome.turns,
                "repair_loops": outcome.repair_loops,
                "final_message": outcome.final_message,
                "steps": module.trace_steps,
                "checkpoints": [
                    {
                        "seq": cp.seq,
                        "state_hash": cp.state_hash[:16],
                        "action_hash": cp.action_hash[:16],
                        "receipt_id": cp.receipt_id,
                        "created_at": cp.created_at,
                    }
                    for cp in outcome.checkpoints
                ],
            }

        compliance_stamp = (
            f"[ChronoMirror Ops | status={result['verdict_label']} | "
            f"receipt={result['receipt_id'] or 'local-compliance-hold'} | "
            f"verified={str(bool(result['receipt_verified'])).lower()} | non-diagnostic]"
        )

        return (
            200,
            {
                "request_id": result["request_id"],
                "gate": gate_name,
                "scenario_id": scenario_id,
                "mode": self.mode,
                "verdict": result["verdict"],
                "verdict_label": result["verdict_label"],
                "blocked_pre_cloud": False,
                "executed": result["executed"],
                "reason": result["reason"],
                "steering": result["steering"],
                "findings": result["findings"],
                "statutory_anchors": result["statutory_anchors"],
                "receipt_id": result["receipt_id"],
                "payload_hash": result["payload_hash"],
                "receipt_verified": result["receipt_verified"],
                "certificate": result["certificate"],
                "journal_seq": result["journal_seq"],
                "phi_firewall": phi_firewall.to_public_dict(),
                "issues": issues,
                "repair_trace": repair_trace,
                "compliance_stamp": compliance_stamp,
                "usage": usage_snap.to_dict(),
                "non_diagnostic_notice": NON_DIAGNOSTIC_NOTICE,
            },
        )

    # 3. GET /api/audit
    def audit(self, *, user_digest: str = LOCAL_USER_DIGEST) -> dict[str, Any]:
        """Return verified SHA-256 DecisionJournal entries and offline receipt verification status."""
        count, head_hash = self._journal.head()
        verification = verify_journal(self.journal_path) if self.journal_path.exists() else None
        chain_valid = bool(verification.ok) if verification is not None else True
        chain_problems = [verification.problem] if (verification is not None and verification.problem) else []

        scoped = user_digest != LOCAL_USER_DIGEST
        receipt_records = self._usage.list_receipt_records(
            user_digest=user_digest if scoped else None
        )
        public_keys = self._receipt_public_keys

        entries_out: list[dict[str, Any]] = []
        verified_receipt_ids: set[str] = set()
        for entry in self._journal.entries():
            req_id = entry.get("request_id")
            meta = receipt_records.get(str(req_id)) if req_id else None
            if scoped and meta is None:
                continue
            signature_status = "not_applicable"
            signature_reason: str | None = None
            receipt_envelope = meta["receipt"] if meta else None

            if isinstance(receipt_envelope, Mapping) and receipt_envelope.get("canonical_payload"):
                expected = VERDICT_ALLOW if meta and meta["verdict"] == "ALLOW" else VERDICT_BLOCK
                try:
                    keys = public_keys if public_keys is not None else AUDIT_PUBLIC_KEYS
                    signed_payload, problem = _signed_payload(receipt_envelope, keys)
                    if problem is not None or signed_payload is None:
                        signature_status = "failed"
                        signature_reason = problem
                    elif signed_payload.get("verdict") != expected:
                        signature_status = "failed"
                        signature_reason = "Signed verdict mismatch"
                    elif entry.get("payload_hash") and signed_payload.get("payload_hash") != entry.get("payload_hash"):
                        signature_status = "failed"
                        signature_reason = "Signed payload_hash mismatch with journal entry"
                    else:
                        signature_status = "verified"
                        rid = str(entry.get("receipt_id") or receipt_envelope.get("id") or req_id or "")
                        if rid:
                            verified_receipt_ids.add(rid)
                except Exception as exc:  # noqa: BLE001
                    signature_status = "failed"
                    signature_reason = str(exc)

            raw_findings = list(entry.get("findings") or [])
            entries_out.append(
                {
                    "seq": entry.get("seq"),
                    "ts": entry.get("ts"),
                    "component": entry.get("component"),
                    "outcome": entry.get("outcome"),
                    "verdict_label": VERDICT_LABELS.get(
                        meta["verdict"] if meta else ("ALLOW" if entry.get("outcome") == "EXECUTED" else "BLOCK"),
                        "Recorded",
                    ),
                    "request_id": req_id,
                    "finding_titles": [human_finding_title(f) for f in raw_findings],
                    "receipt_id": entry.get("receipt_id"),
                    "payload_hash": entry.get("payload_hash"),
                    "entry_hash": entry.get("entry_hash"),
                    "prev_hash": entry.get("prev_hash"),
                    "statutory_anchors": meta["statutory_anchors"] if meta else [],
                    "signature_status": signature_status,
                    "signature_reason": signature_reason,
                }
            )

        entries_out.reverse()
        return {
            "vertical": "healthcare_ops",
            "mode": self.mode,
            "chain": {
                "valid": chain_valid,
                "entry_count": count,
                "head_hash": head_hash,
                "problems": chain_problems,
                "verified_receipts": len(verified_receipt_ids),
            },
            "entries": entries_out,
            "non_diagnostic_notice": NON_DIAGNOSTIC_NOTICE,
        }

    # 4. GET /api/shadow-report
    def shadow_report(self) -> dict[str, Any]:
        """Return render_shadow_report() JSON cards with practitioner labels and zero raw PHI."""
        report = render_shadow_report(
            self._block_store,
            journal=self._journal,
            title="ChronoMirror Ops compliance summary",
            now=self._clock(),
        )
        raw_cards = list(report.data.get("top_findings", []))
        cards = [
            {
                **card,
                "finding_title": human_finding_title(str(card.get("finding", ""))),
            }
            for card in raw_cards
        ]
        return {
            "vertical": "healthcare_ops",
            "mode": self.mode,
            "report": report.data,
            "cards": cards,
            "non_diagnostic_notice": NON_DIAGNOSTIC_NOTICE,
        }

    # 5. GET /api/usage
    def usage(self, *, user_digest: str = LOCAL_USER_DIGEST) -> dict[str, Any]:
        """Return monthly UTC freemium evaluation quota and Enterprise upgrade CTA."""
        return {
            "vertical": "healthcare_ops",
            "mode": self.mode,
            **self._usage.get_usage(user_digest=user_digest).to_dict(),
            "non_diagnostic_notice": NON_DIAGNOSTIC_NOTICE,
        }
