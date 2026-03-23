"""
Synthetic data setup helper.
This is a placeholder to document how to load Synthea data into a FHIR server.
"""

import os
import json
import httpx

FHIR_BASE_URL = os.getenv("FHIR_BASE_URL", "https://hapi.fhir.org/baseR4")


def upload_bundle(bundle_path: str) -> None:
    with open(bundle_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    resp = httpx.post(f"{FHIR_BASE_URL}", json=data)
    resp.raise_for_status()


if __name__ == "__main__":
    # Example: python setup_patients.py ./synthetic_data/patient_bundle.json
    import sys

    if len(sys.argv) < 2:
        print("Usage: python setup_patients.py <bundle.json>")
        raise SystemExit(1)

    upload_bundle(sys.argv[1])
    print("Uploaded synthetic bundle.")
