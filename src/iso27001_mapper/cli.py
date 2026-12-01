"""CLI entrypoint for automated ISO/IEC 27001:2022 evidence mapping & audit reporting."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from iso27001_mapper.controls import evaluate_iso27001_bundle
from iso27001_mapper.dataset import generate_audit_evidence_bundle
from iso27001_mapper.plotting import render_audit_dashboard
from iso27001_mapper.storage import persist_audit_ledger


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run ISO/IEC 27001:2022 automated evidence mapper.")
    parser.add_argument("--out-dir", type=Path, default=Path("outputs"), help="Directory for JSON/CSV/SQLite outputs.")
    parser.add_argument(
        "--chart",
        type=Path,
        default=Path("assets/iso27001_audit_overview.png"),
        help="Path for the 4-panel executive PNG dashboard.",
    )
    args = parser.parse_args(argv)

    bundle, sha256 = generate_audit_evidence_bundle(seed=42)
    report = evaluate_iso27001_bundle(bundle, sha256)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "audit_readiness_report.json").write_text(
        json.dumps(report.model_dump(), indent=2), encoding="utf-8"
    )

    with (args.out_dir / "control_evidence_matrix.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(report.controls[0].model_dump().keys()))
        writer.writeheader()
        for c in report.controls:
            writer.writerow(c.model_dump())

    with (args.out_dir / "remediation_backlog.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(report.remediation_plan[0].model_dump().keys()))
        writer.writeheader()
        for task in report.remediation_plan:
            writer.writerow(task.model_dump())

    persist_audit_ledger(report, args.out_dir / "audit_ledger.db")
    render_audit_dashboard(report, args.chart)

    print(f"ISO/IEC 27001:2022 Evidence Audit Complete | Bundle SHA-256: {report.evidence_bundle_sha256[:16]}...")
    print(
        f"  Self-Assessed Readiness: {report.self_assessed_readiness_pct:.1f}%  |  "
        f"Evidence-Verified: {report.evidence_verified_readiness_pct:.1f}%  |  "
        f"Audit Illusion Gap: -{report.audit_illusion_gap_pp:.1f} pp"
    )
    print(
        f"  Controls: {report.pass_count} PASS | {report.minor_nc_count} MINOR_NC | "
        f"{report.major_nc_count} MAJOR_NC  ->  Verdict: {report.stage2_certification_verdict}"
    )
    print(
        f"  Remediation Effort: {report.hours_to_zero_major_nc:.1f}h to Zero Major NCs | "
        f"{report.total_remediation_hours:.1f}h for 100% full remediation"
    )
    print(f"Artifacts written to: {args.out_dir} and {args.chart}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
