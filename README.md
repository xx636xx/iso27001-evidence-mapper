# ISO/IEC 27001:2022 Automated Evidence Mapper (`iso27001-evidence-mapper`)

> **Problem:** Manual ISO 27001 pre-audit spreadsheets routinely report **>90% readiness** based on written policies, hiding live operational non-conformities (orphaned terminated accounts, privileged admins without MFA, overdue CISA KEVs, or untested DR restores) that trigger **Stage 2 certification failure**.

![ISO/IEC 27001:2022 Evidence Audit Overview](assets/iso27001_audit_overview.png)

## Key Verified Results (10 Core Annex A Controls · 5 Operational Systems)

Cross-checking a deterministic multi-system synthetic evidence bundle (IAM directory, backup/DR logs, vulnerability scans, training LMS, endpoint EDR, and cloud/SIEM inventory; SHA-256 `ee7abff531a0c752...`) against an optimistic manual self-assessment:

| Metric | Manual Self-Assessment | Live Evidence-Verified | Post Major-NC Sprint (23.0h) | Full Remediation (39.0h) |
| :--- | :---: | :---: | :---: | :---: |
| **Overall Audit Readiness** | 94.0% | **65.9%** *(−28.1 pp Audit Illusion Gap)* | **92.9%** | **99.9%** |
| **Control Breakdown** | 8 PASS / 2 PARTIAL | **2 PASS · 4 MINOR NC · 4 MAJOR NC** | **6 PASS · 4 MINOR NC · 0 MAJOR NC** | **10 PASS · 0 NC** |
| **Stage 2 Certification Verdict** | *Assumed Ready* | **FAIL (Major Non-Conformities)** | **CONDITIONAL PASS** | **CERTIFICATION READY** |

### Prioritized Major Non-Conformities Eliminated First (23.0 Engineering/GRC Hours)
1. **`A.8.2` Privileged Access Rights (2.0h)** — 3/14 privileged admins lack MFA (`44%` verified vs `100%` self-assessed)
2. **`A.5.15` Access Control Deprovisioning (4.0h)** — 5 terminated employees still have active accounts (`30%` vs `100%`)
3. **`A.8.13` Backup & Restore Testing (5.0h)** — `erp-prod-db` restore drill is 68 days overdue (`>30d` SLA) + 2 failed jobs (`39%` vs `100%`)
4. **`A.8.8` Technical Vulnerability Management (12.0h)** — 4 overdue Critical/CISA KEV findings `>15d` SLA + 9 High `>30d` (`18%` vs `70%`)

## Quickstart

```bash
python -m venv .venv
# Linux / macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1

pip install -e ".[dev]"

# Run the automated ISO 27001 evidence audit and generate reports + SQLite ledger + chart
python -m iso27001_mapper.cli --out-dir outputs --chart assets/iso27001_audit_overview.png

# Run automated pytest suite (determinism, SQLite idempotency, remediation ranking, CLI)
python -m pytest -v
```

## Exported Audit Artifacts

- `outputs/audit_readiness_report.json` — Complete Pydantic v2 readiness report with SHA-256 bundle fingerprint
- `outputs/control_evidence_matrix.csv` — Auditor-ready Annex A control-by-control matrix
- `outputs/remediation_backlog.csv` — Prioritized remediation sprint ranked by severity & readiness gain per hour
- `outputs/audit_ledger.db` — Tamper-evident, idempotent SQLite audit history ledger
- `assets/iso27001_audit_overview.png` — 4-panel executive GRC dashboard

## Author

**Alejandro Montejo de Luna** — MIT License (`LICENSE`).
