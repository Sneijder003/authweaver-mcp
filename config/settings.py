"""
AuthWeaver Configuration
All settings centralized here. No hardcoded secrets anywhere.
"""

import os
from dotenv import load_dotenv
from pydantic import BaseModel, Field

load_dotenv()


class LLMSettings(BaseModel):
    provider: str = Field(default_factory=lambda: os.getenv("LLM_PROVIDER", "openai"))
    model: str = Field(default_factory=lambda: os.getenv("LLM_MODEL", "gpt-4o-mini"))
    openai_api_key: str = Field(default_factory=lambda: os.getenv("OPENAI_API_KEY", ""))
    google_api_key: str = Field(default_factory=lambda: os.getenv("GOOGLE_API_KEY", ""))
    max_tokens: int = 4096
    temperature: float = 0.1  # Low temperature for clinical accuracy


class FHIRSettings(BaseModel):
    base_url: str = Field(
        default_factory=lambda: os.getenv("FHIR_BASE_URL", "https://hapi.fhir.org/baseR4")
    )
    timeout_seconds: int = 30
    # Only these resource types will be fetched - data minimization
    allowed_resources: list[str] = [
        "Patient",
        "Condition",
        "Observation",
        "MedicationStatement",
        "MedicationRequest",
        "Procedure",
        "DocumentReference",
        "Encounter",
        "DiagnosticReport",
        "CarePlan",
    ]


class SecuritySettings(BaseModel):
    sharp_issuer: str = Field(
        default_factory=lambda: os.getenv("SHARP_ISSUER", "https://app.promptopinion.ai")
    )
    max_requests_per_minute: int = Field(
        default_factory=lambda: int(os.getenv("MAX_REQUESTS_PER_MINUTE", "30"))
    )
    audit_log_path: str = Field(
        default_factory=lambda: os.getenv("AUDIT_LOG_PATH", "./logs/audit.log")
    )


class ServerSettings(BaseModel):
    host: str = Field(default_factory=lambda: os.getenv("SERVER_HOST", "0.0.0.0"))
    port: int = Field(default_factory=lambda: int(os.getenv("SERVER_PORT", "8080")))
    environment: str = Field(default_factory=lambda: os.getenv("ENVIRONMENT", "production"))


class Settings(BaseModel):
    llm: LLMSettings = LLMSettings()
    fhir: FHIRSettings = FHIRSettings()
    security: SecuritySettings = SecuritySettings()
    server: ServerSettings = ServerSettings()


# Singleton
settings = Settings()
