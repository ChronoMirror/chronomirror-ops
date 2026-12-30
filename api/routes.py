"""Standardized 5-route Clinical Operations Compliance JSON API router."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from api.engine import OpsWorkbenchService
from api.usage_store import LOCAL_USER_DIGEST


class PrecheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(default="", max_length=60000)
    fields: dict[str, Any] | None = None
    phi_fields_requested: list[str] = Field(default_factory=list, max_length=64)
    known_names: list[str] = Field(default_factory=list, max_length=32)
    gate: Literal["prior_auth", "allocation", "phi_integrity"] | None = None


class EvaluateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    gate: Literal["prior_auth", "allocation", "phi_integrity"] | None = None
    scenario_id: str | None = Field(default=None, max_length=64)
    document_text: str | None = Field(default=None, max_length=60000)
    fields: dict[str, Any] | None = None
    phi_fields_requested: list[str] = Field(default_factory=list, max_length=64)
    known_names: list[str] = Field(default_factory=list, max_length=32)
    has_clinician_attestation: bool = False
    has_verified_baa: bool = False
    include_repair_trace: bool = False


def _request_user_digest(request: Request) -> str:
    raw = getattr(request.state, "user_digest", LOCAL_USER_DIGEST)
    return str(raw) if raw else LOCAL_USER_DIGEST


def build_workbench_router(service: OpsWorkbenchService) -> APIRouter:
    """Register strictly the 5 standardized vertical governance endpoints."""
    router = APIRouter(prefix="/api", tags=["healthcare-ops-compliance"])

    @router.post("/precheck")
    def post_precheck(body: PrecheckRequest) -> dict[str, Any]:
        return service.precheck(
            text=body.text,
            fields=body.fields,
            phi_fields_requested=body.phi_fields_requested,
            known_names=body.known_names,
            gate=body.gate,
        )

    @router.post("/evaluate")
    def post_evaluate(body: EvaluateRequest, request: Request) -> JSONResponse:
        user_digest = _request_user_digest(request)
        try:
            status_code, payload = service.evaluate(
                gate=body.gate,
                scenario_id=body.scenario_id,
                document_text=body.document_text,
                fields=body.fields,
                phi_fields_requested=body.phi_fields_requested,
                known_names=body.known_names,
                has_clinician_attestation=body.has_clinician_attestation,
                has_verified_baa=body.has_verified_baa,
                include_repair_trace=body.include_repair_trace,
                user_digest=user_digest,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from None
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        return JSONResponse(status_code=status_code, content=payload)

    @router.get("/audit")
    def get_audit(request: Request) -> dict[str, Any]:
        return service.audit(user_digest=_request_user_digest(request))

    @router.get("/shadow-report")
    def get_shadow_report() -> dict[str, Any]:
        return service.shadow_report()

    @router.get("/usage")
    def get_usage(request: Request) -> dict[str, Any]:
        return service.usage(user_digest=_request_user_digest(request))

    return router
