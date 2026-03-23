"""
Audit Logger - HIPAA-aligned audit trail without PHI storage.
"""

import json
import time
import hashlib
import os
from pathlib import Path
from enum import Enum
from typing import Optional, Any
import structlog

logger = structlog.get_logger(__name__)


class AuditEventType(str, Enum):
    TOOL_INVOKED = "TOOL_INVOKED"
    SHARP_VALIDATED = "SHARP_VALIDATED"
    SHARP_REJECTED = "SHARP_REJECTED"
    FHIR_DATA_FETCHED = "FHIR_DATA_FETCHED"
    FHIR_FETCH_FAILED = "FHIR_FETCH_FAILED"
    AI_REASONING_START = "AI_REASONING_START"
    AI_REASONING_COMPLETE = "AI_REASONING_COMPLETE"
    AI_REASONING_FAILED = "AI_REASONING_FAILED"
    EVIDENCE_RETURNED = "EVIDENCE_RETURNED"
    RATE_LIMIT_HIT = "RATE_LIMIT_HIT"
    INJECTION_DETECTED = "INJECTION_DETECTED"
    SANITIZATION_APPLIED = "SANITIZATION_APPLIED"
    ERROR_OCCURRED = "ERROR_OCCURRED"
    MEMORY_PURGED = "MEMORY_PURGED"


class AuditEntry:
    def __init__(
        self,
        event_type: AuditEventType,
        request_id: str,
        patient_id_hash: Optional[str] = None,
        session_id_hash: Optional[str] = None,
        details: Optional[dict] = None,
        success: bool = True,
        duration_ms: Optional[float] = None,
    ):
        self.timestamp = time.time()
        self.timestamp_iso = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(self.timestamp)) + "Z"
        self.event_type = event_type
        self.request_id = request_id
        self.patient_id_hash = patient_id_hash
        self.session_id_hash = session_id_hash
        self.details = details or {}
        self.success = success
        self.duration_ms = duration_ms

    def to_dict(self) -> dict:
        entry = {
            "timestamp": self.timestamp_iso,
            "epoch": self.timestamp,
            "event_type": self.event_type.value,
            "request_id": self.request_id,
            "success": self.success,
        }
        if self.patient_id_hash:
            entry["patient_id_hash"] = self.patient_id_hash
        if self.session_id_hash:
            entry["session_id_hash"] = self.session_id_hash
        if self.duration_ms is not None:
            entry["duration_ms"] = round(self.duration_ms, 2)
        if self.details:
            entry["details"] = self.details
        return entry

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), default=str)


class AuditLogger:
    """Audit logger that never stores raw PHI."""

    PHI_FIELD_BLOCKLIST = {
        "name",
        "given",
        "family",
        "birthdate",
        "birthdate",
        "dob",
        "date_of_birth",
        "ssn",
        "social_security",
        "address",
        "line",
        "city",
        "state",
        "postalcode",
        "zip",
        "zipcode",
        "phone",
        "telecom",
        "email",
        "mrn",
        "medical_record_number",
        "insurance_id",
        "policy_number",
        "subscriber_id",
        "text",
        "div",
        "narrative",
        "note_text",
        "clinical_note_content",
        "raw_note",
        "patient_name",
        "full_name",
    }

    MAX_DETAIL_VALUE_LENGTH = 500

    def __init__(self, log_path: Optional[str] = None):
        self.log_path = log_path
        self._event_count = 0
        self._events_by_type: dict[str, int] = {}

        if self.log_path:
            log_dir = Path(self.log_path).parent
            log_dir.mkdir(parents=True, exist_ok=True)

        logger.info("audit_logger_initialized", log_path=self.log_path or "stdout_only")

    @staticmethod
    def hash_identifier(identifier: str) -> str:
        if not identifier:
            return "none"
        return hashlib.sha256(identifier.encode()).hexdigest()[:12]

    def _scrub_details(self, details: Optional[dict]) -> Optional[dict]:
        if not details:
            return None

        scrubbed = {}
        for key, value in details.items():
            key_lower = key.lower().replace("-", "_").replace(" ", "_")
            if key_lower in self.PHI_FIELD_BLOCKLIST:
                scrubbed[key] = "[PHI_REDACTED]"
                logger.warning("phi_field_scrubbed_from_audit", field_name=key)
                continue

            if isinstance(value, dict):
                scrubbed[key] = self._scrub_details(value)
            elif isinstance(value, list):
                scrubbed[key] = [
                    self._scrub_details(item) if isinstance(item, dict) else self._truncate_value(item)
                    for item in value[:20]
                ]
            elif isinstance(value, str):
                scrubbed[key] = self._sanitize_string_value(key, value)
            else:
                scrubbed[key] = value

        return scrubbed

    def _sanitize_string_value(self, key: str, value: str) -> str:
        import re

        if re.search(r"\b\d{3}-\d{2}-\d{4}\b", value):
            return "[CONTAINS_SSN_PATTERN_REDACTED]"
        if re.search(r"\b\d{3}[-.\s]?\d{3}[-.\s]?\d{4}\b", value):
            return "[CONTAINS_PHONE_PATTERN_REDACTED]"
        if re.search(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", value):
            return "[CONTAINS_EMAIL_PATTERN_REDACTED]"
        if re.search(r"\b(0[1-9]|1[0-2])[-/](0[1-9]|[12]\d|3[01])[-/](19|20)\d{2}\b", value):
            if any(term in key.lower() for term in ["birth", "dob", "born"]):
                return "[DOB_REDACTED]"

        return self._truncate_value(value)

    def _truncate_value(self, value: Any) -> Any:
        if isinstance(value, str) and len(value) > self.MAX_DETAIL_VALUE_LENGTH:
            return value[: self.MAX_DETAIL_VALUE_LENGTH] + f"...[truncated, total {len(value)} chars]"
        return value

    def _write_to_file(self, entry: AuditEntry) -> None:
        if not self.log_path:
            return

        try:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(entry.to_json() + "\n")
                f.flush()
                os.fsync(f.fileno())
        except OSError as e:
            logger.error(
                "audit_log_write_failed",
                error=str(e),
                log_path=self.log_path,
                event_type=entry.event_type.value,
                request_id=entry.request_id,
            )

    def _update_stats(self, event_type: AuditEventType) -> None:
        self._event_count += 1
        event_key = event_type.value
        self._events_by_type[event_key] = self._events_by_type.get(event_key, 0) + 1

    def log(
        self,
        event_type: AuditEventType,
        request_id: str,
        patient_id: Optional[str] = None,
        session_id: Optional[str] = None,
        details: Optional[dict] = None,
        success: bool = True,
        duration_ms: Optional[float] = None,
    ) -> AuditEntry:
        patient_id_hash = self.hash_identifier(patient_id) if patient_id else None
        session_id_hash = self.hash_identifier(session_id) if session_id else None
        safe_details = self._scrub_details(details) if details else None

        entry = AuditEntry(
            event_type=event_type,
            request_id=request_id,
            patient_id_hash=patient_id_hash,
            session_id_hash=session_id_hash,
            details=safe_details,
            success=success,
            duration_ms=duration_ms,
        )

        log_method = logger.info if success else logger.error
        log_method(
            "audit_event",
            event_type=event_type.value,
            request_id=request_id,
            patient_id_hash=patient_id_hash or "none",
            session_id_hash=session_id_hash or "none",
            success=success,
            duration_ms=round(duration_ms, 2) if duration_ms else None,
            details_keys=list(safe_details.keys()) if safe_details else [],
        )

        self._write_to_file(entry)
        self._update_stats(event_type)

        return entry

    def log_tool_invocation(
        self,
        request_id: str,
        patient_id: str,
        session_id: Optional[str],
        tool_name: str,
        procedure_name: str,
    ) -> AuditEntry:
        return self.log(
            event_type=AuditEventType.TOOL_INVOKED,
            request_id=request_id,
            patient_id=patient_id,
            session_id=session_id,
            details={
                "tool_name": tool_name,
                "procedure_name": procedure_name,
            },
        )

    def log_fhir_fetch(
        self,
        request_id: str,
        patient_id: str,
        resource_types: list[str],
        resource_count: int,
        duration_ms: float,
        success: bool = True,
        error: Optional[str] = None,
    ) -> AuditEntry:
        details = {
            "resource_types_requested": resource_types,
            "resources_returned": resource_count,
        }
        if error:
            details["error"] = error[:200]

        return self.log(
            event_type=AuditEventType.FHIR_DATA_FETCHED if success else AuditEventType.FHIR_FETCH_FAILED,
            request_id=request_id,
            patient_id=patient_id,
            details=details,
            success=success,
            duration_ms=duration_ms,
        )

    def log_ai_reasoning(
        self,
        request_id: str,
        patient_id: str,
        phase: str,
        duration_ms: Optional[float] = None,
        model_used: Optional[str] = None,
        tokens_used: Optional[int] = None,
        error: Optional[str] = None,
    ) -> AuditEntry:
        event_map = {
            "start": AuditEventType.AI_REASONING_START,
            "complete": AuditEventType.AI_REASONING_COMPLETE,
            "failed": AuditEventType.AI_REASONING_FAILED,
        }
        event_type = event_map.get(phase, AuditEventType.AI_REASONING_START)
        success = phase != "failed"

        details = {}
        if model_used:
            details["model"] = model_used
        if tokens_used is not None:
            details["tokens_used"] = tokens_used
        if error:
            details["error"] = error[:200]

        return self.log(
            event_type=event_type,
            request_id=request_id,
            patient_id=patient_id,
            details=details if details else None,
            success=success,
            duration_ms=duration_ms,
        )

    def log_evidence_returned(
        self,
        request_id: str,
        patient_id: str,
        evidence_count: int,
        criteria_met: int,
        criteria_total: int,
        duration_ms: float,
    ) -> AuditEntry:
        return self.log(
            event_type=AuditEventType.EVIDENCE_RETURNED,
            request_id=request_id,
            patient_id=patient_id,
            details={
                "evidence_count": evidence_count,
                "criteria_met": criteria_met,
                "criteria_total": criteria_total,
            },
            success=True,
            duration_ms=duration_ms,
        )
