"""
AuthWeaver MCP Server entry point.
"""

import json
from typing import Optional

from config import settings
from tools import AuthWeaverService

try:
    from mcp.server.fastmcp import FastMCP
except Exception:  # pragma: no cover - fallback if MCP is unavailable
    FastMCP = None


service = AuthWeaverService()


def _extract_sharp_context_from_ctx(ctx: object) -> Optional[dict]:
    """Best-effort extraction of SHARP context from MCP context or headers."""
    if ctx is None:
        return None

    # Common patterns for context metadata
    for attr in ("metadata", "context", "extra", "params"):
        if hasattr(ctx, attr):
            val = getattr(ctx, attr)
            if isinstance(val, dict):
                for key in ("sharp", "sharp_context", "context", "launch"):
                    if key in val and isinstance(val[key], dict):
                        return val[key]

    # Try headers
    for attr in ("headers", "request_headers"):
        if hasattr(ctx, attr):
            headers = getattr(ctx, attr)
            if isinstance(headers, dict):
                raw = headers.get("x-sharp-context") or headers.get("X-SHARP-Context")
                if raw:
                    try:
                        return json.loads(raw)
                    except Exception:
                        return None

    return None


if FastMCP:
    mcp = FastMCP("authweaver-mcp")

    @mcp.tool()
    async def extract_prior_auth_evidence(
        procedure_name: str,
        sharp_context: Optional[dict] = None,
        patient_id: Optional[str] = None,
        ctx: Optional[object] = None,
    ) -> dict:
        # Prefer explicit sharp_context, then try MCP context
        context = sharp_context or _extract_sharp_context_from_ctx(ctx)
        return await service.extract_prior_auth_evidence(
            procedure_name=procedure_name,
            sharp_context=context,
            patient_id=patient_id,
        )

    @mcp.tool()
    async def healthcheck() -> dict:
        return {
            "status": "ok",
            "service": "authweaver-mcp",
            "environment": settings.server.environment,
        }

    if __name__ == "__main__":
        mcp.run()
else:
    # Fallback FastAPI server for local testing (non-MCP)
    from fastapi import FastAPI
    from pydantic import BaseModel

    app = FastAPI(title="AuthWeaver MCP (Fallback)")

    class EvidenceRequest(BaseModel):
        procedure_name: str
        sharp_context: Optional[dict] = None
        patient_id: Optional[str] = None

    @app.post("/extract")
    async def extract(req: EvidenceRequest):
        return await service.extract_prior_auth_evidence(
            procedure_name=req.procedure_name,
            sharp_context=req.sharp_context,
            patient_id=req.patient_id,
        )

    @app.get("/health")
    async def health():
        return {"status": "ok", "service": "authweaver-mcp", "mode": "fallback"}

    if __name__ == "__main__":
        import uvicorn

        uvicorn.run(app, host=settings.server.host, port=settings.server.port)
