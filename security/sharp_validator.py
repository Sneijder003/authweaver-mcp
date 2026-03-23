"""
SHARP Context Validator
Validates the SHARP (Security, HIPAA, Authorization, Roles, Permissions)
context headers from the Prompt Opinion platform.
"""

import json
import re
import time
import hashlib
import structlog
from typing import Optional
from pydantic import BaseModel, Field, field_validator

logger = structlog.get_logger(__name__)


class SecurityError(Exception):
    """Raised when SHARP validation fails."""

    def __init__(self, message: str, error_code: str, request_id: str = "unknown"):
        self.message = message
        self.error_code = error_code
        self.request_id = request_id
        super().__init__(self.message)


class SHARPContext(BaseModel):
    """Validated SHARP context object."""

    patient_id: str = Field(..., min_length=1, max_length=256)
    fhir_server_url: Optional[str] = None
    access_token: Optional[str] = None
    token_type: str = "Bearer"
    scope: Optional[str] = None
    session_id: Optional[str] = None
    issuer: Optional[str] = None
    timestamp: float = Field(default_factory=time.time)

    @field_validator("patient_id")
    @classmethod
    def validate_patient_id(cls, v: str) -> str:
        if not re.match(r"^[a-zA-Z0-9\-\.]+$", v):
            raise ValueError("Invalid patient_id format: contains disallowed characters")
        if len(v.strip()) == 0:
            raise ValueError("patient_id cannot be empty or whitespace")
        return v.strip()

    @field_validator("fhir_server_url")
    @classmethod
    def validate_fhir_url(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        v = v.strip()
        dangerous_patterns = ["javascript:", "data:", "file://", "ftp://", "<script"]
        for pattern in dangerous_patterns:
            if pattern.lower() in v.lower():
                raise ValueError(f"Blocked dangerous URL pattern: {pattern}")
        if v and not v.startswith(("https://", "http://localhost", "http://hapi.fhir")):
            logger.warning("fhir_url_not_https", url=v)
        return v

    @field_validator("access_token")
    @classmethod
    def validate_access_token(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        v = v.strip()
        if re.search(r"[\x00-\x1f\x7f]", v):
            raise ValueError("Access token contains invalid control characters")
        if len(v) > 8192:
            raise ValueError("Access token exceeds maximum length (8192 chars)")
        return v

    @field_validator("scope")
    @classmethod
    def validate_scope(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        v = v.strip()
        if not re.match(r"^[\x20-\x7e]+$", v):
            raise ValueError("Scope contains invalid characters")
        return v

    @field_validator("session_id")
    @classmethod
    def validate_session_id(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        v = v.strip()
        if not re.match(r"^[a-zA-Z0-9\-\_\.]+$", v):
            raise ValueError("Session ID contains invalid characters")
        if len(v) > 512:
            raise ValueError("Session ID exceeds maximum length")
        return v


class SHARPValidator:
    """
    Validates and extracts SHARP context from incoming MCP requests.
    """

    MAX_CONTEXT_AGE_SECONDS = 300

    VALID_CONTEXT_KEYS = {
        "patient_id",
        "patientId",
        "patient",
        "fhir_server_url",
        "fhirServerUrl",
        "fhir_base_url",
        "fhirBaseUrl",
        "access_token",
        "accessToken",
        "token",
        "token_type",
        "tokenType",
        "scope",
        "session_id",
        "sessionId",
        "issuer",
        "iss",
        "timestamp",
        "iat",
        "exp",
        "sub",
        "aud",
        "context",
        "launch",
    }

    def __init__(self, expected_issuer: str = "https://app.promptopinion.ai"):
        self.expected_issuer = expected_issuer
        self._validation_count = 0
        self._recent_request_hashes: dict[str, float] = {}

    def _generate_request_id(self) -> str:
        self._validation_count += 1
        return hashlib.sha256(
            f"{time.time()}-{self._validation_count}-{id(self)}".encode()
        ).hexdigest()[:12]

    def _normalize_context_keys(self, context: dict) -> dict:
        key_mapping = {
            "patientId": "patient_id",
            "patient": "patient_id",
            "sub": "patient_id",
            "fhirServerUrl": "fhir_server_url",
            "fhirBaseUrl": "fhir_server_url",
            "fhir_base_url": "fhir_server_url",
            "accessToken": "access_token",
            "token": "access_token",
            "tokenType": "token_type",
            "sessionId": "session_id",
            "iss": "issuer",
            "iat": "timestamp",
        }

        normalized = {}
        for key, value in context.items():
            normalized_key = key_mapping.get(key, key)
            if normalized_key not in normalized or normalized[normalized_key] is None:
                normalized[normalized_key] = value

        return normalized

    def _check_replay(self, context: dict, request_id: str) -> None:
        context_hash = hashlib.sha256(
            json.dumps(context, sort_keys=True, default=str).encode()
        ).hexdigest()

        current_time = time.time()
        expired_keys = [
            k
            for k, v in self._recent_request_hashes.items()
            if current_time - v > self.MAX_CONTEXT_AGE_SECONDS
        ]
        for k in expired_keys:
            del self._recent_request_hashes[k]

        if context_hash in self._recent_request_hashes:
            time_diff = current_time - self._recent_request_hashes[context_hash]
            if time_diff < 2.0:
                logger.warning(
                    "potential_replay_attack_detected",
                    request_id=request_id,
                    time_since_last=time_diff,
                )
                raise SecurityError(
                    message="Potential replay attack detected: duplicate context received",
                    error_code="REPLAY_DETECTED",
                    request_id=request_id,
                )

        self._recent_request_hashes[context_hash] = current_time

    def _extract_patient_id(self, context: dict, request_id: str) -> str:
        if "patient_id" in context and context["patient_id"]:
            return str(context["patient_id"])

        if "context" in context and isinstance(context["context"], dict):
            nested = context["context"]
            for key in ["patient_id", "patientId", "patient", "sub"]:
                if key in nested and nested[key]:
                    return str(nested[key])

        if "launch" in context and isinstance(context["launch"], dict):
            launch = context["launch"]
            for key in ["patient", "patient_id", "patientId"]:
                if key in launch and launch[key]:
                    return str(launch[key])

        logger.error(
            "patient_id_not_found",
            request_id=request_id,
            available_keys=list(context.keys()),
        )
        raise SecurityError(
            message=(
                "SHARP context does not contain a valid patient_id. "
                "Ensure the Prompt Opinion platform is passing patient context."
            ),
            error_code="MISSING_PATIENT_ID",
            request_id=request_id,
        )

    def _extract_fhir_server_url(self, context: dict) -> Optional[str]:
        for key in ["fhir_server_url", "fhirServerUrl", "fhir_base_url", "fhirBaseUrl"]:
            if key in context and context[key]:
                return str(context[key])

        if "context" in context and isinstance(context["context"], dict):
            nested = context["context"]
            for key in ["fhir_server_url", "fhirServerUrl", "fhir_base_url"]:
                if key in nested and nested[key]:
                    return str(nested[key])

        return None

    def _validate_timestamp(self, context: dict, request_id: str) -> None:
        timestamp = context.get("timestamp") or context.get("iat")
        if timestamp is not None:
            try:
                ts = float(timestamp)
                age = time.time() - ts
                if age > self.MAX_CONTEXT_AGE_SECONDS:
                    logger.warning(
                        "stale_sharp_context",
                        request_id=request_id,
                        age_seconds=age,
                        max_age=self.MAX_CONTEXT_AGE_SECONDS,
                    )
                if age < -60:
                    logger.warning(
                        "future_timestamp_detected",
                        request_id=request_id,
                        age_seconds=age,
                    )
            except (ValueError, TypeError):
                logger.warning(
                    "invalid_timestamp_format",
                    request_id=request_id,
                    timestamp=timestamp,
                )

    def _validate_issuer(self, context: dict, request_id: str) -> None:
        issuer = context.get("issuer") or context.get("iss")
        if issuer is not None and issuer != self.expected_issuer:
            logger.warning(
                "issuer_mismatch",
                request_id=request_id,
                expected=self.expected_issuer,
                received=issuer,
            )

    def validate(self, context: dict) -> SHARPContext:
        request_id = self._generate_request_id()

        logger.info("sharp_validation_start", request_id=request_id)

        if not context:
            logger.error("sharp_context_missing", request_id=request_id)
            raise SecurityError(
                message=(
                    "No SHARP context provided. AuthWeaver requires a valid SHARP context "
                    "from the Prompt Opinion platform to securely identify the patient."
                ),
                error_code="MISSING_CONTEXT",
                request_id=request_id,
            )

        if not isinstance(context, dict):
            logger.error(
                "sharp_context_invalid_type",
                request_id=request_id,
                received_type=type(context).__name__,
            )
            raise SecurityError(
                message=f"SHARP context must be a dictionary, received {type(context).__name__}",
                error_code="INVALID_CONTEXT_TYPE",
                request_id=request_id,
            )

        context_size = len(json.dumps(context, default=str))
        if context_size > 65536:
            logger.error(
                "sharp_context_too_large",
                request_id=request_id,
                size_bytes=context_size,
            )
            raise SecurityError(
                message=(
                    f"SHARP context exceeds maximum size ({context_size} bytes > 65536 bytes)"
                ),
                error_code="CONTEXT_TOO_LARGE",
                request_id=request_id,
            )

        self._check_replay(context, request_id)
        normalized = self._normalize_context_keys(context)
        patient_id = self._extract_patient_id(normalized, request_id)
        self._validate_timestamp(normalized, request_id)
        self._validate_issuer(normalized, request_id)

        fhir_server_url = self._extract_fhir_server_url(normalized)
        access_token = normalized.get("access_token")
        token_type = normalized.get("token_type", "Bearer")
        scope = normalized.get("scope")
        session_id = normalized.get("session_id")
        issuer = normalized.get("issuer")

        try:
            sharp_context = SHARPContext(
                patient_id=patient_id,
                fhir_server_url=fhir_server_url,
                access_token=access_token,
                token_type=token_type,
                scope=scope,
                session_id=session_id,
                issuer=issuer,
                timestamp=time.time(),
            )
        except Exception as e:
            logger.error(
                "sharp_context_construction_failed",
                request_id=request_id,
                error=str(e),
            )
            raise SecurityError(
                message=f"Failed to construct valid SHARP context: {str(e)}",
                error_code="CONTEXT_CONSTRUCTION_FAILED",
                request_id=request_id,
            )

        patient_id_hash = hashlib.sha256(patient_id.encode()).hexdigest()[:8]

        logger.info(
            "sharp_validation_success",
            request_id=request_id,
            patient_id_hash=patient_id_hash,
            has_fhir_url=fhir_server_url is not None,
            has_access_token=access_token is not None,
            has_session_id=session_id is not None,
        )

        return sharp_context

    def validate_or_default(self, context: Optional[dict], default_patient_id: str | None = None) -> SHARPContext:
        if context:
            return self.validate(context)

        if default_patient_id:
            logger.warning(
                "using_default_sharp_context",
                patient_id_hash=hashlib.sha256(default_patient_id.encode()).hexdigest()[:8],
                message="This should only happen in development/testing",
            )
            return SHARPContext(
                patient_id=default_patient_id,
                issuer="development-fallback",
            )

        raise SecurityError(
            message="No SHARP context provided and no default available",
            error_code="MISSING_CONTEXT",
            request_id="no-context",
        )

    def get_stats(self) -> dict:
        return {
            "total_validations": self._validation_count,
            "cached_replay_hashes": len(self._recent_request_hashes),
        }
