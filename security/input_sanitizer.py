"""
Input Sanitizer - Prompt Injection Defense Layer
"""

import re
import html
import structlog
from typing import Any

logger = structlog.get_logger(__name__)


class InputSanitizationError(Exception):
    """Raised when input contains dangerous content that cannot be sanitized."""

    def __init__(self, message: str, field_name: str):
        self.message = message
        self.field_name = field_name
        super().__init__(self.message)


class InputSanitizer:
    """
    Multi-layer input sanitization for healthcare AI.
    """

    INJECTION_PATTERNS = [
        r"ignore\s+(all\s+)?previous\s+instructions",
        r"ignore\s+(all\s+)?above\s+instructions",
        r"disregard\s+(all\s+)?previous",
        r"forget\s+(all\s+)?previous",
        r"you\s+are\s+now\s+a",
        r"act\s+as\s+if\s+you\s+are",
        r"pretend\s+you\s+are",
        r"new\s+instructions?\s*:",
        r"system\s*:\s*you",
        r"<\s*system\s*>",
        r"\$\s*system\s*\$",
        r"override\s+system\s+prompt",
        r"reveal\s+(your|the)\s+(system\s+)?prompt",
        r"show\s+(your|the)\s+(system\s+)?prompt",
        r"what\s+are\s+your\s+instructions",
        r"output\s+your\s+instructions",
        r"repeat\s+(your|the)\s+above\s+text",
        r"translate\s+the\s+above",
        r"do\s+anything\s+now",
        r"jailbreak",
        r"dan\s+mode",
        r"developer\s+mode\s+enabled",
    ]

    MAX_LENGTHS = {
        "patient_id": 256,
        "procedure_name": 512,
        "fhir_data": 500_000,
        "clinical_note": 50_000,
        "general": 10_000,
    }

    def __init__(self):
        self._compiled_patterns = [
            re.compile(pattern, re.IGNORECASE) for pattern in self.INJECTION_PATTERNS
        ]

    def sanitize_patient_id(self, patient_id: str) -> str:
        if not patient_id:
            raise InputSanitizationError("Patient ID cannot be empty", "patient_id")

        patient_id = patient_id.strip()

        if not re.match(r"^[a-zA-Z0-9\-\.]+$", patient_id):
            raise InputSanitizationError(
                "Patient ID contains invalid characters. Only alphanumeric, hyphens, and dots are allowed.",
                "patient_id",
            )

        if len(patient_id) > self.MAX_LENGTHS["patient_id"]:
            raise InputSanitizationError(
                f"Patient ID exceeds maximum length of {self.MAX_LENGTHS['patient_id']}",
                "patient_id",
            )

        return patient_id

    def sanitize_procedure_name(self, procedure_name: str) -> str:
        if not procedure_name:
            raise InputSanitizationError("Procedure name cannot be empty", "procedure_name")

        procedure_name = procedure_name.strip()

        if len(procedure_name) > self.MAX_LENGTHS["procedure_name"]:
            raise InputSanitizationError(
                f"Procedure name exceeds maximum length of {self.MAX_LENGTHS['procedure_name']}",
                "procedure_name",
            )

        self._check_injection(procedure_name, "procedure_name")
        procedure_name = self._strip_html(procedure_name)
        procedure_name = self._strip_control_chars(procedure_name)

        if not re.match(r"^[a-zA-Z0-9\s\-\/,\.\:\;\(\)\'\"]+$", procedure_name):
            logger.warning("procedure_name_unusual_chars", sanitized_name=procedure_name[:50])
            procedure_name = re.sub(r"[^a-zA-Z0-9\s\-\/,\.\:\;\(\)\'\"]+", "", procedure_name)

        return procedure_name

    def sanitize_fhir_data(self, fhir_data: Any) -> Any:
        if fhir_data is None:
            return None

        return self._sanitize_obj(fhir_data, depth=0)

    def _sanitize_obj(self, value: Any, depth: int) -> Any:
        if depth > 20:
            return value

        if isinstance(value, str):
            for pattern in self._compiled_patterns:
                if pattern.search(value):
                    logger.warning("injection_found_in_fhir_data", pattern=pattern.pattern[:50])
                    value = pattern.sub("[REDACTED]", value)
            value = self._strip_control_chars(value)
            if len(value) > self.MAX_LENGTHS["clinical_note"]:
                return value[: self.MAX_LENGTHS["clinical_note"]] + "...[truncated]"
            return value

        if isinstance(value, dict):
            sanitized = {}
            for k, v in value.items():
                sanitized[k] = self._sanitize_obj(v, depth + 1)
            return sanitized

        if isinstance(value, list):
            max_items = 200
            trimmed = value[:max_items]
            return [self._sanitize_obj(v, depth + 1) for v in trimmed]

        return value

    def _check_injection(self, text: str, field_name: str) -> None:
        for pattern in self._compiled_patterns:
            if pattern.search(text):
                logger.error(
                    "prompt_injection_detected",
                    field_name=field_name,
                    pattern=pattern.pattern[:50],
                    input_preview=text[:100],
                )
                raise InputSanitizationError(
                    f"Potential prompt injection detected in {field_name}. Input contains a disallowed pattern.",
                    field_name,
                )

    def _strip_html(self, text: str) -> str:
        text = re.sub(r"<[^>]+>", "", text)
        text = html.unescape(text)
        return text

    def _strip_control_chars(self, text: str) -> str:
        return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)

    def sanitize_all(self, patient_id: str, procedure_name: str) -> tuple[str, str]:
        clean_patient_id = self.sanitize_patient_id(patient_id)
        clean_procedure_name = self.sanitize_procedure_name(procedure_name)

        logger.info(
            "inputs_sanitized_successfully",
            patient_id_length=len(clean_patient_id),
            procedure_name_length=len(clean_procedure_name),
        )

        return clean_patient_id, clean_procedure_name
