"""Thin Clinical-Ops Governance Engine composing published ramen foundry 0.8.4 primitives.

Zero duplicated core or healthcare gate, ledger, journal, block-store, or harness classes.
Enforces per-tenant storage isolation, pre-cloud Safe Harbor 18-identifier PHI screening,
and zero-PHI persistence across SQLite, journals, BlockStore, and error responses.
"""

from __future__ import annotations

import hashlib
import math
import re
import threading
import time
import unicodedata
import uuid
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ramen_ai.verifier import AUDIT_PUBLIC_KEYS, VERDICT_ALLOW, VERDICT_BLOCK, _signed_payload
from ramen_foundry.core.block_store import BlockObservation
from ramen_foundry.core.journal import (
    GENESIS_HASH,
    DecisionJournal,
    JsonlDecisionJournal,
    MemoryDecisionJournal,
    verify_journal,
)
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
from ramen_foundry.healthcare.phi_detector import (
    REDACTED_PHI,
    RESTRICTED_ZIP3_PREFIXES,
    _FIELD_CATEGORY_MAP,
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
from api.security import ensure_private_dir, ensure_private_file, reject_symlink_path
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

MAX_FIELDS_DEPTH = 8
MAX_FIELDS_NODES = 256
MAX_TENANT_CACHE_SIZE = 64

_TENANT_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_INDEX_SEGMENT_RE = re.compile(r"^\[\d+\]$")
_KEY_NORMALIZER_RE = re.compile(r"[^a-z0-9]+")
_ZIP_VALUE_RE = re.compile(r"^\s*(\d{3})(?:(\d{2})(?:-\d{4})?)?\s*$")
_AGE_NUMERIC_RE = re.compile(r"^\s*(\d{1,3})\s*$")
_YEAR_ONLY_RE = re.compile(r"^\s*(?:19|20)\d{2}\s*$")

_SAFE_FIELD_PATH_ALLOWLIST: frozenset[str] = frozenset(
    {*_FIELD_CATEGORY_MAP.keys(), "age", "document", "fields"}
)

# Zero-width / control / NUL characters stripped before Safe Harbor screening.
_INVISIBLE_CHARS = frozenset(
    {
        "\x00",
        "\u00ad",
        "\u200b",
        "\u200c",
        "\u200d",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2060",
        "\ufeff",
    }
)
_DASH_TRANS = str.maketrans(
    {
        chr(code): "-"
        for code in (0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2015, 0x2212, 0xFE58, 0xFE63, 0xFF0D)
    }
)

# Bounded O(n) pre-filtered email regex (immune to quadratic backtracking on 64 KB payloads).
_BOUNDED_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,10}[A-Za-z]{2,24}\b"
)

# Expanded pre-cloud Safe Harbor text patterns (bounded quantifiers, linear-time).
_EXTRA_PHI_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ssn", re.compile(r"\b\d{3}[ .]\d{2}[ .]\d{4}\b")),
    (
        "ssn",
        re.compile(
            r"(?i)\b(?:s\.?\s*s\.?\s*n\.?|soc(?:ial)?\.?\s*sec(?:urity)?(?:\s+(?:no\.?|num(?:ber)?|#))?)"
            r"\s*[:#=-]?\s*\d{3}[-.\s]?\d{2}[-.\s]?\d{4}\b"
        ),
    ),
    ("date_or_age_over_89", re.compile(r"\b(?:19|20)\d{2}[-/.](?:0?[1-9]|1[0-2])[-/.](?:0?[1-9]|[12]\d|3[01])\b")),
    ("date_or_age_over_89", re.compile(r"\b(?:0?[1-9]|1[0-2])[-/.](?:0?[1-9]|[12]\d|3[01])[-/.](?:19|20)\d{2}\b")),
    ("date_or_age_over_89", re.compile(r"\b(?:1[3-9]|2\d|3[01])[-/.](?:0?[1-9]|1[0-2])[-/.](?:19|20)\d{2}\b")),
    (
        "date_or_age_over_89",
        re.compile(
            r"(?i)\b(?:dob|d\.o\.b\.?|birth\s*date|date\s+of\s+birth|born|admit(?:ted|sion)?\s*date|"
            r"discharge\s*date|date\s+of\s+service|dos)\s*[:#=-]?\s*(?:\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}|\d{8})\b"
        ),
    ),
    (
        "date_or_age_over_89",
        re.compile(
            r"(?i)\b(?:[12]\d|3[01]|0?[1-9])\s+(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|"
            r"jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)"
            r",?\s+(?:19|20)\d{2}\b"
        ),
    ),
    (
        "date_or_age_over_89",
        re.compile(
            r"(?i)\b(?:(?:9\d|1[0-2]\d)(?:\.\d+)?(?!\+)\s*-?\s*(?:y/?o|y\.o\.|yr|yrs|year|years)(?:\s*-?\s*old)?\b|"
            r"age\s*[:=-]?\s*(?:9\d|1[0-2]\d)(?:\.\d+)?(?!\+|(?:\s+or\s+older))\b)"
        ),
    ),
    ("telephone", re.compile(r"(?<!\d)(?:\+?1[-.\s]?)?\(\d{3}\)[-.\s]?\d{3}[-.\s]?\d{4}(?!\d)")),
    (
        "telephone",
        re.compile(
            r"(?i)\b(?:phone|tel(?:ephone)?|mobile|cell|callback|call\s+back)\s*(?:no\.?|num(?:ber)?|#)?\s*"
            r"[:#=-]?\s*(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]?\d{3}[-.\s]?\d{4}\b"
        ),
    ),
    (
        "medical_record_number",
        re.compile(
            r"(?i)\b(?:mrn|med(?:ical)?\s+rec(?:ord)?(?:\s*(?:no\.?|num(?:ber)?|#))?|"
            r"chart\s*(?:id|no\.?|num(?:ber)?|#)|patient\s*(?:id|no\.?|num(?:ber)?|#))"
            r"\s*(?:no\.?|num(?:ber)?|#)?\s*[:#=-]?\s*[A-Z0-9][A-Z0-9-]{3,24}\b"
        ),
    ),
    (
        "name",
        re.compile(
            r"\b(?i:patient|member|enrollee|subject|claimant|subscriber|beneficiary|"
            r"full\s+name|patient\s+name|member\s+name|enrollee\s+name|name)\s*[:=-]\s*"
            r"(?:(?i:mr|mrs|ms|miss|mx|dr)\.?\s+)?"
            r"(?:[A-Z][a-z'-]+,\s*[A-Z][a-z'-]+(?:\s+[A-Z]\.?)?|"
            r"(?:[A-Z]\.|[A-Z][a-z'-]+)(?:\s+[A-Z]\.?)?\s+[A-Z][a-z'-]+)"
        ),
    ),
    (
        "name",
        re.compile(
            r"\b(?i:dear)\s+(?:(?i:mr|mrs|ms|miss|mx|dr)\.?\s+)?[A-Z][a-z'-]+(?:\s+[A-Z]\.?)?\s+[A-Z][a-z'-]+"
        ),
    ),
)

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


def validate_fields_bounds(
    value: Any,
    *,
    max_depth: int = MAX_FIELDS_DEPTH,
    max_nodes: int = MAX_FIELDS_NODES,
) -> None:
    """Iteratively validate nesting depth and total node count of structured fields."""
    stack: list[tuple[Any, int]] = [(value, 0)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"fields exceeds maximum nesting depth of {max_depth}.")
        nodes += 1
        if nodes > max_nodes:
            raise ValueError(f"fields exceeds maximum node count of {max_nodes}.")
        if isinstance(current, Mapping):
            for child in current.values():
                if isinstance(child, (Mapping, list, tuple)):
                    stack.append((child, depth + 1))
                else:
                    nodes += 1
                    if nodes > max_nodes:
                        raise ValueError(f"fields exceeds maximum node count of {max_nodes}.")
        elif isinstance(current, (list, tuple)):
            for child in current:
                if isinstance(child, (Mapping, list, tuple)):
                    stack.append((child, depth + 1))
                else:
                    nodes += 1
                    if nodes > max_nodes:
                        raise ValueError(f"fields exceeds maximum node count of {max_nodes}.")


def _norm_field_key(name: str) -> str:
    return _KEY_NORMALIZER_RE.sub("_", name.strip().lower()).strip("_")


def _normalize_for_phi_scan(text: str) -> str:
    """Apply NFKC normalization, strip NUL/invisible characters, and unify dash variants."""
    if not text:
        return ""
    nfkc = unicodedata.normalize("NFKC", text)
    stripped = "".join(ch for ch in nfkc if ch not in _INVISIBLE_CHARS)
    return stripped.translate(_DASH_TRANS)


def _sanitize_field_path(raw_path: str | None) -> str | None:
    """Keep only allowlisted schema field names and array indices; redact custom dict keys."""
    if not raw_path or not isinstance(raw_path, str):
        return None
    parts: list[str] = []
    for raw_seg in raw_path.split("."):
        if not raw_seg:
            continue
        bracket_idx = raw_seg.find("[")
        if bracket_idx == 0 and _INDEX_SEGMENT_RE.fullmatch(raw_seg):
            parts.append(raw_seg)
            continue
        base = raw_seg[:bracket_idx] if bracket_idx > 0 else raw_seg
        suffix = raw_seg[bracket_idx:] if bracket_idx > 0 else ""
        if suffix and not _INDEX_SEGMENT_RE.fullmatch(suffix):
            suffix = ""
        norm = _norm_field_key(base)
        safe_base = norm if norm in _SAFE_FIELD_PATH_ALLOWLIST else "[redacted-field]"
        parts.append(f"{safe_base}{suffix}")
    return ".".join(parts) if parts else None


def _is_safe_zip_scalar(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    match = _ZIP_VALUE_RE.fullmatch(value)
    if match is None or match.group(2) is not None:
        return False
    prefix = match.group(1)
    return prefix == "000" or prefix not in RESTRICTED_ZIP3_PREFIXES


def _is_year_only_scalar(value: Any) -> bool:
    if isinstance(value, int) and not isinstance(value, bool):
        return 1900 <= value <= 2100
    return isinstance(value, str) and _YEAR_ONLY_RE.fullmatch(value) is not None


def _is_safe_age_scalar(value: Any) -> tuple[bool, bool]:
    """Return (is_safe_age, should_also_scan_content)."""
    if isinstance(value, bool):
        return True, False
    if isinstance(value, (int, float)):
        num = float(value)
        if not math.isfinite(num) or num > 89.0:
            return False, False
        return True, False
    if isinstance(value, str):
        stripped = _normalize_for_phi_scan(value).strip()
        if stripped in ("90+", "90 or older"):
            return True, False
        match = _AGE_NUMERIC_RE.fullmatch(stripped)
        if match is not None:
            return int(match.group(1)) <= 89, False
        return True, True
    return True, True


def _compile_known_name_patterns(known_names: Sequence[str]) -> tuple[re.Pattern[str], ...]:
    patterns: list[re.Pattern[str]] = []
    for name in known_names:
        if isinstance(name, str):
            norm = _normalize_for_phi_scan(name).strip()
            if len(norm) >= 3:
                patterns.append(re.compile(r"(?i)(?<!\w)" + re.escape(norm) + r"(?!\w)"))
    return tuple(patterns)


def _scan_text_hardened(
    text: str,
    *,
    field_path: str | None,
    known_names: tuple[str, ...],
    known_patterns: tuple[re.Pattern[str], ...],
    findings: list[dict[str, str | None]],
    categories: set[str],
) -> None:
    """Scan one text string with NFKC/NUL normalization, bounded email check, and expanded patterns."""
    if not text:
        return
    normalized = _normalize_for_phi_scan(text)
    if not normalized:
        return
    safe_path = _sanitize_field_path(field_path)

    def _add(category: str, source: str) -> None:
        categories.add(category)
        rec = {"category": category, "source": source, "field_path": safe_path}
        if rec not in findings:
            findings.append(rec)

    # Delegate 17 non-email categories to published ramen_foundry Safe Harbor scanner.
    base_scan = scan_safe_harbor_phi(
        normalized,
        known_names=known_names,
        allowed_categories=("email",),
    )
    for item in base_scan.findings:
        _add(item.category, item.source)

    # Bounded O(n) pre-filtered email scan (protects against quadratic backtracking).
    if "@" in normalized and _BOUNDED_EMAIL_RE.search(normalized):
        _add("email", "pattern")

    for category, pattern in _EXTRA_PHI_PATTERNS:
        if pattern.search(normalized):
            _add(category, "pattern")

    for name_pat in known_patterns:
        if name_pat.search(normalized):
            _add("name", "known_name")


def _scan_fields_hardened(
    value: Any,
    *,
    path: str,
    depth: int,
    known_names: tuple[str, ...],
    known_patterns: tuple[re.Pattern[str], ...],
    findings: list[dict[str, str | None]],
    categories: set[str],
) -> None:
    """Walk structured fields safely with depth bounds, sanitized field_paths, and age/scalar checks."""
    if depth > MAX_FIELDS_DEPTH:
        raise ValueError(f"fields exceeds maximum nesting depth of {MAX_FIELDS_DEPTH}.")
    if isinstance(value, str):
        _scan_text_hardened(
            value,
            field_path=path or None,
            known_names=known_names,
            known_patterns=known_patterns,
            findings=findings,
            categories=categories,
        )
        return
    if isinstance(value, Mapping):
        for raw_key, item in value.items():
            key_str = str(raw_key)
            child_path = f"{path}.{key_str}" if path else key_str
            safe_child = _sanitize_field_path(child_path)
            norm = _norm_field_key(key_str)
            if item is None or (isinstance(item, str) and not item.strip()):
                continue
            if norm == "age":
                is_safe, scan_content = _is_safe_age_scalar(item)
                if not is_safe:
                    categories.add("date_or_age_over_89")
                    rec = {
                        "category": "date_or_age_over_89",
                        "source": "field_name",
                        "field_path": safe_child,
                    }
                    if rec not in findings:
                        findings.append(rec)
                if scan_content:
                    _scan_fields_hardened(
                        item,
                        path=child_path,
                        depth=depth + 1,
                        known_names=known_names,
                        known_patterns=known_patterns,
                        findings=findings,
                        categories=categories,
                    )
                continue
            mapped = _FIELD_CATEGORY_MAP.get(norm)
            if mapped is not None:
                if (
                    mapped == "geographic_subdivision"
                    and norm in ("zip", "zip_code", "zipcode", "postal_code", "postcode")
                    and _is_safe_zip_scalar(item)
                ):
                    continue
                if mapped == "date_or_age_over_89" and _is_year_only_scalar(item):
                    continue
                categories.add(mapped)
                rec = {"category": mapped, "source": "field_name", "field_path": safe_child}
                if rec not in findings:
                    findings.append(rec)
                continue
            _scan_fields_hardened(
                item,
                path=child_path,
                depth=depth + 1,
                known_names=known_names,
                known_patterns=known_patterns,
                findings=findings,
                categories=categories,
            )
        return
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        for index, item in enumerate(value):
            child_path = f"{path}[{index}]" if path else f"[{index}]"
            _scan_fields_hardened(
                item,
                path=child_path,
                depth=depth + 1,
                known_names=known_names,
                known_patterns=known_patterns,
                findings=findings,
                categories=categories,
            )


def _redact_text_hardened(text: str, *, known_names: Sequence[str] = ()) -> str:
    """Scrub Safe Harbor identifiers (including expanded patterns and known_names) cleanly."""
    if not text:
        return ""
    cleaned = _normalize_for_phi_scan(text)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > 2048:
        cleaned = cleaned[:2048]
    for name_pat in _compile_known_name_patterns(known_names):
        cleaned = name_pat.sub(REDACTED_PHI, cleaned)
    if "@" in cleaned:
        cleaned = _BOUNDED_EMAIL_RE.sub(REDACTED_PHI, cleaned)
    for _cat, pattern in _EXTRA_PHI_PATTERNS:
        cleaned = pattern.sub(REDACTED_PHI, cleaned)
    cleaned = redact_safe_harbor_phi(cleaned, known_names=known_names)
    return cleaned


@dataclass(frozen=True)
class PhiFirewallResult:
    """Zero-leak Safe Harbor scan result carrying categories and sanitized field paths only."""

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


class _EmptyBlockStore:
    """Read-only empty BlockStore passed to render_shadow_report before a tenant has recorded blocks."""

    def record(self, observation: BlockObservation) -> Any:
        return None

    def export_candidates(self, destination: Any, **kwargs: Any) -> int:
        return 0

    def close(self) -> None:
        return None


class _TenantStores:
    """Isolated per-tenant SQLite ledger, BlockStore, DecisionJournal, gates, and write lock."""

    def __init__(
        self,
        *,
        root_dir: Path,
        mode: str,
        client: _VerdictObserverClient,
        keyring: LocalKeyring,
        receipt_public_keys: dict[str, str] | None,
        clock: Callable[[], datetime],
    ) -> None:
        self.root_dir = ensure_private_dir(root_dir)
        self.ledger_path = self.root_dir / "healthcare_ledger.sqlite"
        self.block_store_path = self.root_dir / "block_store.sqlite"
        self.journal_path = self.root_dir / "decision_journal.jsonl"
        self.checkpoint_path = self.root_dir / "harness_checkpoints.sqlite"

        for target in (
            self.ledger_path,
            self.block_store_path,
            self.journal_path,
            self.checkpoint_path,
        ):
            reject_symlink_path(target, check_sidecars=True)

        self.gate_lock = threading.Lock()
        self.ledger = SqliteHealthcareLedger(self.ledger_path, clock=clock)
        seed_healthcare_ledger(self.ledger)
        ensure_private_file(self.ledger_path)

        self.block_store = SqliteBlockStore(self.block_store_path)
        ensure_private_file(self.block_store_path)

        self.journal: DecisionJournal = JsonlDecisionJournal(self.journal_path, clock=clock)
        ensure_private_file(self.journal_path)

        cp_init = SqliteCheckpointStore(self.checkpoint_path)
        cp_init.close()
        ensure_private_file(self.checkpoint_path)

        self.prior_auth_gate = PriorAuthGate(
            client=client,
            ledger=self.ledger,
            executor=_RecordingPriorAuthExecutor(),
            clinician_public_keys=keyring.clinician_public_keys,
            shadow_mode=False,
            block_store=self.block_store,
            block_store_arguments=False,
            journal=self.journal,
            public_keys=receipt_public_keys,
            clock=clock,
        )
        self.allocation_gate = ProxyBiasAllocationGate(
            client=client,
            ledger=self.ledger,
            executor=_RecordingAllocationExecutor(),
            protected_attributes=PROTECTED_ATTRIBUTES,
            proxy_features=PROXY_FEATURES,
            allowed_clinical_protocol_attributes=ALLOWED_CLINICAL_PROTOCOL_ATTRIBUTES,
            shadow_mode=False,
            block_store=self.block_store,
            block_store_arguments=False,
            journal=self.journal,
            public_keys=receipt_public_keys,
            clock=clock,
        )
        self.phi_gate = PhiDataIntegrityGate(
            client=client,
            ledger=self.ledger,
            executor=_RecordingExchangeExecutor(),
            shadow_mode=False,
            block_store=self.block_store,
            block_store_arguments=False,
            journal=self.journal,
            public_keys=receipt_public_keys,
            clock=clock,
        )
        if mode == "local" and receipt_public_keys is not None:
            for gate_obj in (self.prior_auth_gate, self.allocation_gate, self.phi_gate):
                agent = getattr(gate_obj, "_agent", None)
                guard = getattr(agent, "_guard", None)
                if guard is not None:
                    guard._public_keys = dict(receipt_public_keys)

    def tighten_files(self) -> None:
        ensure_private_file(self.ledger_path)
        ensure_private_file(self.block_store_path)
        ensure_private_file(self.journal_path)
        ensure_private_file(self.checkpoint_path)

    def close(self) -> None:
        with self.gate_lock:
            self.ledger.close()
            self.block_store.close()
            self.tighten_files()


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
        safe_paths = [
            str(f["field_path"])
            for f in phi_firewall.findings
            if f.get("field_path") and "[redacted-field]" not in str(f["field_path"])
        ]
        loc_note = f" in field(s): {', '.join(dict.fromkeys(safe_paths))}" if safe_paths else ""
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
        tenant: _TenantStores,
        gate: str,
        scenario_id: str | None,
        state_hash: str,
        user_digest: str,
    ) -> None:
        self._service = service
        self._tenant = tenant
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
        outcome = self._service._run_gate_once_locked(self._tenant, gate_name, gate_payload)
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
    """Reusable non-diagnostic healthcare operations compliance service backed by ramen foundry 0.8.4."""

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
        self.usage_path = self.data_dir / "usage_store.sqlite"
        reject_symlink_path(self.usage_path, check_sidecars=True)

        self.keyring = LocalKeyring.generate()
        raw_client = (
            build_offline_client(self.keyring, clock=self._clock)
            if mode == "local"
            else build_keyed_client()
        )
        self._client = _VerdictObserverClient(raw_client)
        self._receipt_public_keys = self.keyring.receipt_public_keys if mode == "local" else None

        self._usage = SqliteUsageStore(
            self.usage_path,
            monthly_limit=monthly_limit,
            clock=self._clock,
        )

        self._tenants_lock = threading.Lock()
        self._tenants: OrderedDict[str, _TenantStores] = OrderedDict()

        self._local_tenant = _TenantStores(
            root_dir=self.data_dir,
            mode=self.mode,
            client=self._client,
            keyring=self.keyring,
            receipt_public_keys=self._receipt_public_keys,
            clock=self._clock,
        )
        # Preserve direct attribute references for local mode and unit-test introspection.
        self.ledger_path = self._local_tenant.ledger_path
        self.block_store_path = self._local_tenant.block_store_path
        self.journal_path = self._local_tenant.journal_path
        self.checkpoint_path = self._local_tenant.checkpoint_path
        self._ledger = self._local_tenant.ledger
        self._block_store = self._local_tenant.block_store
        self._journal = self._local_tenant.journal
        self._prior_auth_gate = self._local_tenant.prior_auth_gate
        self._allocation_gate = self._local_tenant.allocation_gate
        self._phi_gate = self._local_tenant.phi_gate

    def _tenant_dir_for(self, user_digest: str) -> Path:
        if user_digest == LOCAL_USER_DIGEST:
            return self.data_dir
        if not _TENANT_DIGEST_RE.fullmatch(user_digest):
            raise ValueError("Invalid tenant identifier.")
        tenants_root = ensure_private_dir(self.data_dir / "tenants")
        return tenants_root / user_digest[:32]

    def _get_tenant(self, user_digest: str, *, create: bool = True) -> _TenantStores | None:
        key = user_digest or LOCAL_USER_DIGEST
        if key == LOCAL_USER_DIGEST:
            return self._local_tenant
        if not _TENANT_DIGEST_RE.fullmatch(key):
            raise ValueError("Invalid tenant identifier.")
        tenant_key = key[:32]
        with self._tenants_lock:
            cached = self._tenants.get(tenant_key)
            if cached is not None:
                self._tenants.move_to_end(tenant_key)
                return cached
            tenant_dir = self.data_dir / "tenants" / tenant_key
            if not create:
                if not tenant_dir.exists():
                    return None
                reject_symlink_path(tenant_dir, check_sidecars=False)
            tenant_dir = self._tenant_dir_for(key)
            stores = _TenantStores(
                root_dir=tenant_dir,
                mode=self.mode,
                client=self._client,
                keyring=self.keyring,
                receipt_public_keys=self._receipt_public_keys,
                clock=self._clock,
            )
            self._tenants[tenant_key] = stores
            self._evict_tenants_locked()
            return stores

    def _evict_tenants_locked(self) -> None:
        while len(self._tenants) > MAX_TENANT_CACHE_SIZE:
            evicted = False
            for old_key, old_stores in list(self._tenants.items()):
                if old_stores.gate_lock.acquire(blocking=False):
                    try:
                        del self._tenants[old_key]
                        old_stores.ledger.close()
                        old_stores.block_store.close()
                        old_stores.tighten_files()
                    finally:
                        old_stores.gate_lock.release()
                    evicted = True
                    break
            if not evicted:
                break

    def close(self) -> None:
        with self._tenants_lock:
            tenants = list(self._tenants.values())
            self._tenants.clear()
        for stores in tenants:
            stores.close()
        self._local_tenant.close()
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
        """Hard pre-cloud HIPAA Safe Harbor 18-identifier screen (zero raw PHI returned)."""
        started = time.perf_counter()
        names = tuple(
            _normalize_for_phi_scan(n).strip()
            for n in known_names
            if isinstance(n, str) and _normalize_for_phi_scan(n).strip()
        )
        known_patterns = _compile_known_name_patterns(names)
        findings: list[dict[str, str | None]] = []
        categories: set[str] = set()

        # Scan text and fields strictly separately so fields["document"] can never shadow text.
        if text:
            _scan_text_hardened(
                text,
                field_path=None,
                known_names=names,
                known_patterns=known_patterns,
                findings=findings,
                categories=categories,
            )

        if fields:
            validate_fields_bounds(fields, max_depth=MAX_FIELDS_DEPTH, max_nodes=MAX_FIELDS_NODES)
            _scan_fields_hardened(
                fields,
                path="",
                depth=0,
                known_names=names,
                known_patterns=known_patterns,
                findings=findings,
                categories=categories,
            )

        if phi_fields_requested:
            field_scan = scan_phi_field_names(phi_fields_requested)
            categories.update(field_scan.categories)
            for item in field_scan.findings:
                rec = {
                    "category": item.category,
                    "source": item.source,
                    "field_path": _sanitize_field_path(item.field_path),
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

    def _run_gate_once_locked(
        self,
        tenant: _TenantStores,
        gate: str,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        self._client.clear()
        if gate == "prior_auth":
            decision = tenant.prior_auth_gate.submit(payload)
        elif gate == "allocation":
            decision = tenant.allocation_gate.submit(payload)
        elif gate == "phi_integrity":
            decision = tenant.phi_gate.submit(payload)
        else:
            raise ValueError("Unsupported gate.")

        tenant.tighten_files()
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
        known_names: Sequence[str] = (),
    ) -> dict[str, Any]:
        """Build a de-identified gate payload from freeform packet text (already PHI-screened)."""
        doc_sha = hashlib.sha256(document_text.encode("utf-8")).hexdigest()[:12]
        cleaned = _redact_text_hardened(document_text, known_names=known_names)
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

        raise ValueError("Unsupported gate.")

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
        """Validate inputs -> pre-cloud Safe Harbor PHI block (0 credits) -> quota -> tenant gate."""
        # Step 1: Validate inputs BEFORE deducting any monthly quota credit (404/422 never burn quota).
        if fields is not None:
            validate_fields_bounds(fields, max_depth=MAX_FIELDS_DEPTH, max_nodes=MAX_FIELDS_NODES)

        if scenario_id is not None:
            if scenario_id not in SCENARIO_INDEX:
                raise KeyError("Unknown scenario_id.")
            resolved_gate = SCENARIO_INDEX[scenario_id].gate
            analyzed_text = SCENARIO_INDEX[scenario_id].sample_text
            raw_text_to_screen = document_text or analyzed_text
        else:
            if gate not in ("prior_auth", "allocation", "phi_integrity"):
                raise ValueError("gate must be 'prior_auth', 'allocation', or 'phi_integrity'")
            analyzed_text = (document_text or "").strip()
            if not analyzed_text:
                raise ValueError("document_text is required when scenario_id is omitted")
            resolved_gate = gate
            raw_text_to_screen = document_text or ""

        request_id = f"req_{uuid.uuid4().hex[:14]}"

        # Step 2: Hard pre-cloud Safe Harbor 18-ID PHI firewall runs BEFORE quota deduction & cloud calls.
        phi_firewall = self.run_local_phi_firewall(
            text=raw_text_to_screen,
            fields=fields,
            phi_fields_requested=phi_fields_requested,
            known_names=known_names,
        )
        if phi_firewall.blocked:
            tenant = self._get_tenant(user_digest, create=True)
            assert tenant is not None
            digest_material = f"{request_id}:{len(raw_text_to_screen)}:{','.join(phi_firewall.categories)}"
            payload_hash = hashlib.sha256(
                (raw_text_to_screen + digest_material).encode("utf-8")
            ).hexdigest()
            safe_journal_paths = [
                str(f["field_path"])
                for f in phi_firewall.findings
                if f.get("field_path") and "[redacted-field]" not in str(f["field_path"])
            ]
            with tenant.gate_lock:
                tenant.block_store.record(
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
                journal_entry = tenant.journal.append(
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
                            "field_paths": list(dict.fromkeys(safe_journal_paths)),
                        },
                    }
                )
                tenant.tighten_files()
            self._usage.record_receipt_meta(
                request_id=request_id,
                user_digest=user_digest,
                gate=resolved_gate,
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
            usage_snap = self._usage.get_usage(user_digest=user_digest)
            issues = _build_practitioner_issues(
                phi_firewall=phi_firewall,
                text="",
                gate=resolved_gate,
            )
            stamp = (
                f"[ChronoMirror Ops | status={VERDICT_LABELS['BLOCK']} | "
                f"check={request_id} | pre-cloud-phi-screen | non-diagnostic]"
            )
            return (
                200,
                {
                    "request_id": request_id,
                    "gate": resolved_gate,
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

        # Step 3: Deduct 1 monthly evaluation credit ONLY after validation and clean PHI screening.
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

        if scenario_id is not None:
            gate_name, gate_payload = build_scenario_request(
                scenario_id,
                self.keyring,
                request_id=request_id,
                repaired=False,
            )
        else:
            gate_name = resolved_gate
            gate_payload = self._build_custom_request(
                gate=gate_name,
                document_text=analyzed_text,
                request_id=request_id,
                has_clinician_attestation=has_clinician_attestation,
                has_verified_baa=has_verified_baa,
                known_names=known_names,
            )

        tenant = self._get_tenant(user_digest, create=True)
        assert tenant is not None

        with tenant.gate_lock:
            result = self._run_gate_once_locked(tenant, gate_name, gate_payload)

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
                tenant=tenant,
                gate=gate_name,
                scenario_id=harness_scenario,
                state_hash=state_hash,
                user_digest=user_digest,
            )
            with tenant.gate_lock:
                reject_symlink_path(tenant.checkpoint_path, check_sidecars=True)
                checkpoints = SqliteCheckpointStore(tenant.checkpoint_path)
                try:
                    harness = BrainHarness(
                        llm=_ScriptedRepairLlm(gate=gate_name, can_repair=can_repair),
                        module=module,
                        gateway=_RepairExecutionGateway(),
                        memory=FoundryMemoryPort(tenant.block_store),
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
                    ensure_private_file(tenant.checkpoint_path)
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
        """Return per-tenant verified SHA-256 DecisionJournal entries and offline receipt parity."""
        tenant = self._get_tenant(user_digest, create=False)
        if tenant is None:
            return {
                "vertical": "healthcare_ops",
                "mode": self.mode,
                "chain": {
                    "valid": True,
                    "entry_count": 0,
                    "head_hash": GENESIS_HASH,
                    "problems": [],
                    "verified_receipts": 0,
                },
                "entries": [],
                "non_diagnostic_notice": NON_DIAGNOSTIC_NOTICE,
            }

        with tenant.gate_lock:
            count, head_hash = tenant.journal.head()
            verification = verify_journal(tenant.journal_path) if tenant.journal_path.exists() else None
            raw_entries = list(tenant.journal.entries())

        chain_valid = bool(verification.ok) if verification is not None else True
        chain_problems = [verification.problem] if (verification is not None and verification.problem) else []

        scoped = user_digest != LOCAL_USER_DIGEST
        receipt_records = self._usage.list_receipt_records(
            user_digest=user_digest if scoped else None
        )
        public_keys = self._receipt_public_keys

        entries_out: list[dict[str, Any]] = []
        verified_receipt_ids: set[str] = set()
        for entry in raw_entries:
            req_id = entry.get("request_id")
            meta = receipt_records.get(str(req_id)) if req_id else None
            if scoped and meta is None:
                continue
            signature_status = "not_applicable"
            signature_reason: str | None = None
            receipt_envelope = meta["receipt"] if meta else None

            if isinstance(receipt_envelope, Mapping) and receipt_envelope.get("canonical_payload"):
                expected = VERDICT_ALLOW if meta and meta["verdict"] == "ALLOW" else VERDICT_BLOCK
                entry_payload_hash = entry.get("payload_hash")
                entry_receipt_id = entry.get("receipt_id")
                try:
                    keys = public_keys if public_keys is not None else AUDIT_PUBLIC_KEYS
                    signed_payload, problem = _signed_payload(receipt_envelope, keys)
                    if problem is not None or signed_payload is None:
                        signature_status = "failed"
                        signature_reason = problem
                    elif signed_payload.get("verdict") != expected:
                        signature_status = "failed"
                        signature_reason = "Signed verdict mismatch"
                    elif not isinstance(entry_payload_hash, str) or not entry_payload_hash.strip():
                        signature_status = "failed"
                        signature_reason = "Journal entry missing payload_hash"
                    elif signed_payload.get("payload_hash") != entry_payload_hash:
                        signature_status = "failed"
                        signature_reason = "Signed payload_hash mismatch with journal entry"
                    elif not isinstance(entry_receipt_id, str) or not entry_receipt_id.strip():
                        signature_status = "failed"
                        signature_reason = "Journal entry missing receipt_id"
                    elif signed_payload.get("id") != entry_receipt_id or receipt_envelope.get("id") != entry_receipt_id:
                        signature_status = "failed"
                        signature_reason = "Signed receipt_id mismatch with journal entry"
                    elif signed_payload.get("kid") != receipt_envelope.get("kid"):
                        signature_status = "failed"
                        signature_reason = "Signed kid mismatch with receipt envelope"
                    else:
                        signature_status = "verified"
                        verified_receipt_ids.add(entry_receipt_id)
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
    def shadow_report(self, *, user_digest: str = LOCAL_USER_DIGEST) -> dict[str, Any]:
        """Return per-tenant render_shadow_report() JSON cards with zero cross-tenant or PHI leakage."""
        tenant = self._get_tenant(user_digest, create=False)
        if tenant is None:
            report = render_shadow_report(
                _EmptyBlockStore(),
                journal=MemoryDecisionJournal(clock=self._clock),
                title="ChronoMirror Ops compliance summary",
                now=self._clock(),
            )
        else:
            with tenant.gate_lock:
                report = render_shadow_report(
                    tenant.block_store,
                    journal=tenant.journal,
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
