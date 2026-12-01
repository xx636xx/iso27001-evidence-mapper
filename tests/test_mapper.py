"""Automated pytest suite for ISO/IEC 27001:2022 evidence mapper, ledger persistence, and CLI."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from iso27001_mapper.cli import main as cli_main
from iso27001_mapper.controls import evaluate_iso27001_bundle
from iso27001_mapper.dataset import generate_audit_evidence_bundle
from iso27001_mapper.storage import persist_audit_ledger


def test_evidence_evaluation_exposes_audit_illusion_gap() -> None:
    bundle, sha256 = generate_audit_evidence_bundle(seed=42)
    report = evaluate_iso27001_bundle(bundle, sha256)

    assert report.controls_evaluated == 10
    assert report.self_assessed_readiness_pct > 90.0
    assert report.evidence_verified_readiness_pct < 75.0
    assert report.audit_illusion_gap_pp > 20.0
    assert report.major_nc_count >= 3
    assert report.stage2_certification_verdict == "FAIL (MAJOR NON-CONFORMITIES)"

    # All MAJOR_NC tasks must be scheduled strictly before MINOR_NC tasks
    severities = [t.severity for t in report.remediation_plan]
    last_major = max(i for i, s in enumerate(severities) if s == "MAJOR_NC")
    first_minor = min(i for i, s in enumerate(severities) if s == "MINOR_NC")
    assert last_major < first_minor
    assert report.remediation_plan[-1].projected_readiness_pct >= 99.5


def test_sha256_determinism_and_sqlite_ledger(tmp_path: Path) -> None:
    bundle_a, sha_a = generate_audit_evidence_bundle(seed=42)
    bundle_b, sha_b = generate_audit_evidence_bundle(seed=42)
    assert sha_a == sha_b

    report = evaluate_iso27001_bundle(bundle_a, sha_a)
    db_path = tmp_path / "ledger.db"
    persist_audit_ledger(report, db_path)
    # Re-persisting the same evidence bundle must be idempotent
    persist_audit_ledger(report, db_path)

    conn = sqlite3.connect(str(db_path))
    runs = conn.execute("SELECT COUNT(*) FROM audit_runs").fetchone()[0]
    evals = conn.execute("SELECT COUNT(*) FROM control_evaluations").fetchone()[0]
    conn.close()
    assert runs == 1
    assert evals == 10


def test_cli_end_to_end(tmp_path: Path) -> None:
    out_dir = tmp_path / "outputs"
    chart_path = tmp_path / "iso_overview.png"
    code = cli_main(["--out-dir", str(out_dir), "--chart", str(chart_path)])
    assert code == 0
    assert (out_dir / "audit_readiness_report.json").exists()
    assert (out_dir / "control_evidence_matrix.csv").exists()
    assert (out_dir / "remediation_backlog.csv").exists()
    assert (out_dir / "audit_ledger.db").exists()
    assert chart_path.exists() and chart_path.stat().st_size > 20_000
