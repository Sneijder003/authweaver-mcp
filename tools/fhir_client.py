"""
FHIR Client - minimal, read-only queries for synthetic data.
"""

import time
import httpx
from typing import Optional


class FHIRClient:
    def __init__(self, base_url: str, timeout_seconds: int = 30):
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds

    async def fetch_patient_resources(
        self,
        patient_id: str,
        resource_types: list[str],
        access_token: Optional[str] = None,
    ) -> tuple[dict, int, float]:
        headers = {}
        if access_token:
            headers["Authorization"] = f"Bearer {access_token}"

        results: dict[str, dict] = {}
        total_count = 0
        started = time.time()

        async with httpx.AsyncClient(timeout=self.timeout_seconds, headers=headers) as client:
            for resource in resource_types:
                if resource == "Patient":
                    url = f"{self.base_url}/Patient/{patient_id}"
                    resp = await client.get(url)
                    resp.raise_for_status()
                    data = resp.json()
                    results[resource] = data
                    total_count += 1
                    continue

                # Search by patient or subject where supported
                url = f"{self.base_url}/{resource}"
                params = {
                    "patient": patient_id,
                    "subject": f"Patient/{patient_id}",
                    "_count": 50,
                }
                resp = await client.get(url, params=params)
                resp.raise_for_status()
                data = resp.json()
                results[resource] = data
                total_count += len(data.get("entry", []) or [])

        duration_ms = (time.time() - started) * 1000
        return results, total_count, duration_ms
