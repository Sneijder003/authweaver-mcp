"""
Medical Necessity Criteria Templates
These define what evidence the AI should look for based on the procedure.
"""

PRIOR_AUTH_CRITERIA = {
    "lumbar_mri": {
        "procedure_name": "Lumbar MRI",
        "cpt_codes": ["72148", "72149", "72158"],
        "icd10_codes": ["M54.5", "M54.16", "M54.17", "M51.16", "M51.17"],
        "criteria": [
            "Documented lower back pain for 6+ weeks",
            "Failed conservative therapy (physical therapy, NSAIDs, rest)",
            "Progressive neurological deficit (weakness, numbness, bowel/bladder changes)",
            "Red flag symptoms (unexplained weight loss, history of cancer, fever)",
            "Prior imaging results if available",
        ],
        "required_evidence_count": 2,
    },
    "knee_mri": {
        "procedure_name": "Knee MRI",
        "cpt_codes": ["73721", "73722", "73723"],
        "icd10_codes": ["M23.50", "M17.11", "M17.12", "S83.511A"],
        "criteria": [
            "Documented knee pain or instability for 4+ weeks",
            "Physical examination findings (positive McMurray, Lachman, or drawer test)",
            "Failed conservative treatment (RICE, physical therapy, bracing)",
            "Mechanical symptoms (locking, catching, giving way)",
            "X-ray completed showing no fracture",
        ],
        "required_evidence_count": 2,
    },
    "ct_abdomen": {
        "procedure_name": "CT Abdomen/Pelvis",
        "cpt_codes": ["74176", "74177", "74178"],
        "icd10_codes": ["R10.9", "R10.0", "R19.00", "K35.80"],
        "criteria": [
            "Acute abdominal pain with concerning features",
            "Abnormal lab results (elevated WBC, lipase, liver enzymes)",
            "Suspected appendicitis, diverticulitis, or bowel obstruction",
            "Failed initial workup (X-ray, ultrasound inconclusive)",
            "History of abdominal malignancy requiring surveillance",
        ],
        "required_evidence_count": 1,
    },
    "specialty_medication": {
        "procedure_name": "Specialty Medication Authorization",
        "cpt_codes": [],
        "icd10_codes": [],
        "criteria": [
            "Confirmed diagnosis requiring specialty medication",
            "Failed step therapy (tried and failed generic/first-line alternatives)",
            "Documented contraindication to preferred alternatives",
            "Lab results supporting diagnosis and treatment need",
            "Specialist recommendation or referral documentation",
        ],
        "required_evidence_count": 2,
    },
    "general": {
        "procedure_name": "General Prior Authorization",
        "cpt_codes": [],
        "icd10_codes": [],
        "criteria": [
            "Clinical indication and diagnosis supporting the procedure",
            "Conservative treatment history",
            "Relevant diagnostic test results",
            "Specialist evaluation or referral",
            "Patient symptoms and functional limitations",
        ],
        "required_evidence_count": 1,
    },
}


def get_criteria(procedure_key: str) -> dict:
    """Get criteria for a procedure, falling back to general if not found."""
    if not procedure_key:
        return PRIOR_AUTH_CRITERIA["general"]

    normalized = procedure_key.lower().replace(" ", "_")
    if normalized in PRIOR_AUTH_CRITERIA:
        return PRIOR_AUTH_CRITERIA[normalized]

    procedure_lower = procedure_key.lower()
    for key, criteria in PRIOR_AUTH_CRITERIA.items():
        if key in procedure_lower or procedure_lower in key:
            return criteria
        if criteria["procedure_name"].lower() in procedure_lower:
            return criteria

    return PRIOR_AUTH_CRITERIA["general"]
