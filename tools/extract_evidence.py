"""
Core tool logic for AuthWeaver.
"""

import time
from typing import Any
from pydantic import BaseModel, Field

from config import settings, get_criteria
from security import (
    SHARPValidator,
    InputSanitizer,
    SlidingWindowRateLimiter,
    AuditLogger,
    AuditEventType,
    RateLimitExceeded,
    SecurityError,
    InputSanitizationError,
)
from tools.fhir_client import FHIRClient
from tools.ai_engine import AIEngine, AIEngineError


class EvidenceItem(BaseModel):
    criterion: str
    evidence: str
    source: str


class EvidencePacket(BaseModel):
    procedure: str
    criteria_met: list[EvidenceItem] = Field(default_factory=list)
    criteria_not_met: list[str] = Field(default_factory=list)
    clinical_summary: str


class AuthWeaverService:
    def __init__(self):
        self.sharp_validator = SHARPValidator(expected_issuer=settings.security.sharp_issuer)
        self.sanitizer = InputSanitizer()
        self.rate_limiter = SlidingWindowRateLimiter(
            max_requests=settings.security.max_requests_per_minute,
            window_seconds=60,
        )
        self.audit_logger = AuditLogger(log_path=settings.security.audit_log_path)
        self.ai_engine = AIEngine()

    async def extract_prior_auth_evidence(
        self,
        procedure_name: str,
        sharp_context: dict | None = None,
        patient_id: str | None = None,
    ) -> dict:
        request_start = time.time()
        request_id = f"req-{int(request_start * 1000)}"

        # Validate SHARP context (or allow dev fallback)
        try:
            sharp = self.sharp_validator.validate_or_default(sharp_context, default_patient_id=patient_id)
        except SecurityError as e:
            self.audit_logger.log(
                event_type=AuditEventType.SHARP_REJECTED,
                request_id=e.request_id,
                success=False,
                details={"error": e.error_code},
            )
            raise

        # Rate limiting by session or patient
        try:
            self.rate_limiter.check(session_id=sharp.session_id, patient_id=sharp.patient_id)
        except RateLimitExceeded:
            self.audit_logger.log(
                event_type=AuditEventType.RATE_LIMIT_HIT,
                request_id=request_id,
                patient_id=sharp.patient_id,
                success=False,
                details={"message": "rate_limited"},
            )
            raise

        # Sanitize inputs
        try:
            clean_patient_id, clean_procedure = self.sanitizer.sanitize_all(
                sharp.patient_id, procedure_name
            )
        except InputSanitizationError:
            self.audit_logger.log(
                event_type=AuditEventType.INJECTION_DETECTED,
                request_id=request_id,
                patient_id=sharp.patient_id,
                success=False,
            )
            raise

        # Load criteria
        criteria = get_criteria(clean_procedure)

        # Fetch FHIR data
        fhir_client = FHIRClient(
            base_url=sharp.fhir_server_url or settings.fhir.base_url,
            timeout_seconds=settings.fhir.timeout_seconds,
        )

        fhir_started = time.time()
        fhir_data, resource_count, fhir_ms = await fhir_client.fetch_patient_resources(
            clean_patient_id,
            settings.fhir.allowed_resources,
            access_token=sharp.access_token,
        )

        self.audit_logger.log_fhir_fetch(
            request_id=request_id,
            patient_id=clean_patient_id,
            resource_types=settings.fhir.allowed_resources,
            resource_count=resource_count,
            duration_ms=fhir_ms,
            success=True,
        )

        # Sanitize FHIR data before LLM
        safe_fhir = self.sanitizer.sanitize_fhir_data(fhir_data)

        # AI reasoning
        ai_started = time.time()
        self.audit_logger.log_ai_reasoning(
            request_id=request_id,
            patient_id=clean_patient_id,
            phase="start",
            model_used=settings.llm.model,
        )

        try:
            raw = await self.ai_engine.extract_evidence(
                criteria["procedure_name"],
                criteria["criteria"],
                safe_fhir,
            )
            parsed = self.ai_engine.extract_json(raw)
            packet = EvidencePacket(**parsed)
        except (AIEngineError, ValueError, Exception) as e:
            self.audit_logger.log_ai_reasoning(
                request_id=request_id,
                patient_id=clean_patient_id,
                phase="failed",
                duration_ms=(time.time() - ai_started) * 1000,
                error=str(e),
            )
            raise

        self.audit_logger.log_ai_reasoning(
            request_id=request_id,
            patient_id=clean_patient_id,
            phase="complete",
            duration_ms=(time.time() - ai_started) * 1000,
            model_used=settings.llm.model,
        )

        self.audit_logger.log_evidence_returned(
            request_id=request_id,
            patient_id=clean_patient_id,
            evidence_count=len(packet.criteria_met),
            criteria_met=len(packet.criteria_met),
            criteria_total=len(criteria["criteria"]),
            duration_ms=(time.time() - request_start) * 1000,
        )

        return packet.model_dump()
