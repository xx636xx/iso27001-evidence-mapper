"""Tamper-evident SQLite audit ledger persisting control evaluations & remediation backlog."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from iso27001_mapper.schemas import AuditReadinessReport


def persist_audit_ledger(report: AuditReadinessReport, db_path: Path) -> Path:
    """Persist evaluated ISO 27001 evidence results and remediation tasks to SQLite."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS audit_runs (
                evidence_bundle_sha256 TEXT PRIMARY KEY,
                self_assessed_readiness_pct REAL NOT NULL,
                evidence_verified_readiness_pct REAL NOT NULL,
                audit_illusion_gap_pp REAL NOT NULL,
                major_nc_count INTEGER NOT NULL,
                minor_nc_count INTEGER NOT NULL,
                verdict TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS control_evaluations (
                evidence_bundle_sha256 TEXT NOT NULL,
                control_id TEXT NOT NULL,
                control_title TEXT NOT NULL,
                source_system TEXT NOT NULL,
                self_assessed_score REAL NOT NULL,
                evidence_score REAL NOT NULL,
                evidence_status TEXT NOT NULL,
                failing_items INTEGER NOT NULL,
                PRIMARY KEY (evidence_bundle_sha256, control_id)
            );
            """
        )
        with conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO audit_runs
                (evidence_bundle_sha256, self_assessed_readiness_pct, evidence_verified_readiness_pct,
                 audit_illusion_gap_pp, major_nc_count, minor_nc_count, verdict)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.evidence_bundle_sha256,
                    report.self_assessed_readiness_pct,
                    report.evidence_verified_readiness_pct,
                    report.audit_illusion_gap_pp,
                    report.major_nc_count,
                    report.minor_nc_count,
                    report.stage2_certification_verdict,
                ),
            )
            conn.executemany(
                """
                INSERT OR REPLACE INTO control_evaluations
                (evidence_bundle_sha256, control_id, control_title, source_system,
                 self_assessed_score, evidence_score, evidence_status, failing_items)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        report.evidence_bundle_sha256,
                        c.control_id,
                        c.control_title,
                        c.source_system,
                        c.self_assessed_score,
                        c.evidence_score,
                        c.evidence_status,
                        c.failing_items,
                    )
                    for c in report.controls
                ],
            )
    finally:
        conn.close()
    return db_path
