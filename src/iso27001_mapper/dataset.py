"""Deterministic synthetic multi-system SME/mid-market audit evidence bundle."""

from __future__ import annotations

import hashlib
import json
import numpy as np


def generate_audit_evidence_bundle(seed: int = 42) -> tuple[dict, str]:
    """Generate realistic multi-system operational telemetry + optimistic manual self-assessment.

    Systems simulated:
    - IAM Directory (120 users: 14 privileged admins, 106 standard users)
    - Backup & DR Logs (90 daily backup jobs across 3 critical databases + restore test dates)
    - Vulnerability Scanner (160 findings across prod/staging with KEV/Critical/High/Medium ages)
    - Security Training LMS (115 active employees)
    - Cloud & Endpoint Asset Inventory (80 endpoints + 24 production servers/data stores)
    """
    rng = np.random.default_rng(seed)

    # 1. IAM Directory (120 accounts)
    iam_users: list[dict] = []
    for i in range(120):
        is_priv = i < 14
        # Realistic failure: 5 terminated employees still have active accounts!
        is_terminated_active = i in (18, 37, 64, 89, 105)
        # Realistic failure: 3 of 14 privileged admins lack MFA; 6 standard users lack MFA
        mfa_enabled = False if (is_priv and i in (2, 7, 11)) or (not is_priv and i in (22, 41, 55, 73, 94, 110)) else True
        # Access review freshness: 4 of 14 privileged accounts haven't been reviewed in > 90 days
        days_since_review = int(rng.integers(115, 210)) if (is_priv and i in (1, 5, 9, 13)) else int(rng.integers(10, 78))
        # Stale API keys > 90 days on 7 accounts
        api_key_age_days = int(rng.integers(105, 260)) if i in (2, 14, 29, 44, 60, 81, 99) else int(rng.integers(5, 75))
        iam_users.append(
            {
                "user_id": f"usr-{i+1:03d}",
                "role": "privileged_admin" if is_priv else "standard_user",
                "employment_status": "terminated" if is_terminated_active else "active",
                "account_enabled": True,
                "mfa_enabled": mfa_enabled,
                "days_since_access_review": days_since_review,
                "api_key_age_days": api_key_age_days,
            }
        )

    # 2. Backup & DR Logs (90 jobs + last verified restore test age)
    backup_jobs: list[dict] = []
    for i in range(90):
        db = ["erp-prod-db", "crm-prod-db", "analytics-dw"][i % 3]
        # 88/90 succeeded (97.8%), but erp-prod-db hasn't had a verified restore test in 68 days!
        status = "FAILED" if i in (17, 62) else "SUCCESS"
        restore_test_age = 68 if db == "erp-prod-db" else (24 if db == "crm-prod-db" else 18)
        backup_jobs.append(
            {
                "job_id": f"bkp-{i+1:03d}",
                "system": db,
                "status": status,
                "encrypted_aes256": True,
                "days_since_restore_test": restore_test_age,
            }
        )

    # 3. Vulnerability Scanner (160 active findings)
    vuln_findings: list[dict] = []
    for i in range(160):
        if i < 6:
            sev, kev = "CRITICAL", i < 3
            age = int(rng.integers(22, 54)) if i < 4 else int(rng.integers(3, 12))
        elif i < 34:
            sev, kev = "HIGH", False
            age = int(rng.integers(38, 75)) if i < 15 else int(rng.integers(4, 26))
        else:
            sev, kev = "MEDIUM", False
            age = int(rng.integers(5, 85))
        vuln_findings.append(
            {
                "finding_id": f"vln-{i+1:03d}",
                "severity": sev,
                "is_cisa_kev": kev,
                "age_days": age,
                "environment": "prod" if i % 2 == 0 else "staging",
            }
        )

    # 4. Security Awareness Training LMS (115 active employees)
    training_records: list[dict] = []
    for i in range(115):
        # 101/115 completed within 365 days (87.8% — below 95% policy target -> Minor NC)
        completed = i < 101
        training_records.append(
            {
                "employee_id": f"emp-{i+1:03d}",
                "annual_iso_training_completed": completed,
                "phishing_sim_passed": i < 107,
            }
        )

    # 5. Endpoints (80) & Production Assets (24) for EDR, SIEM Logging, and Cryptography
    endpoints: list[dict] = []
    for i in range(80):
        # 79/80 have healthy EDR (98.75% -> PASS!)
        edr_healthy = i != 53
        endpoints.append(
            {
                "endpoint_id": f"ep-{i+1:03d}",
                "edr_agent_active": edr_healthy,
                "signatures_current": edr_healthy,
            }
        )

    prod_assets: list[dict] = []
    for i in range(24):
        # 20/24 forward immutable logs to SIEM (4 missing -> Minor/Major NC)
        siem_logging = i not in (4, 11, 19, 22)
        # 24/24 enforce TLS 1.2+ & AES-256 encryption (100% -> PASS!)
        encrypted_transit_rest = True
        prod_assets.append(
            {
                "asset_id": f"srv-{i+1:02d}",
                "siem_immutable_logging": siem_logging,
                "tls12_and_aes256_enforced": encrypted_transit_rest,
            }
        )

    # 6. Optimistic Manual Self-Assessment Spreadsheet (typical pre-audit policy illusion)
    self_assessment = {
        "A.5.15": {"status": "PASS", "score": 100.0},
        "A.5.18": {"status": "PASS", "score": 100.0},
        "A.6.3": {"status": "PASS", "score": 100.0},
        "A.8.2": {"status": "PASS", "score": 100.0},
        "A.8.5": {"status": "PARTIAL", "score": 70.0},
        "A.8.7": {"status": "PASS", "score": 100.0},
        "A.8.8": {"status": "PARTIAL", "score": 70.0},
        "A.8.13": {"status": "PASS", "score": 100.0},
        "A.8.15": {"status": "PASS", "score": 100.0},
        "A.8.24": {"status": "PASS", "score": 100.0},
    }

    bundle = {
        "iam_users": iam_users,
        "backup_jobs": backup_jobs,
        "vuln_findings": vuln_findings,
        "training_records": training_records,
        "endpoints": endpoints,
        "prod_assets": prod_assets,
        "self_assessment": self_assessment,
    }
    canonical = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    return bundle, digest
