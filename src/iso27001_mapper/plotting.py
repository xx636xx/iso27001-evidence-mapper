"""4-panel executive ISO/IEC 27001:2022 Audit Readiness & Evidence Gap dashboard."""

from __future__ import annotations

from pathlib import Path
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from iso27001_mapper.schemas import AuditReadinessReport


def render_audit_dashboard(report: AuditReadinessReport, output_path: Path) -> Path:
    """Render a high-contrast 2x2 executive GRC dashboard."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "axes.edgecolor": "#334155",
            "axes.linewidth": 0.9,
            "grid.color": "#CBD5E1",
            "grid.linestyle": "--",
            "grid.alpha": 0.6,
        }
    )

    fig, axes = plt.subplots(2, 2, figsize=(15.5, 9.8), dpi=160)
    fig.patch.set_facecolor("#F8FAFC")

    fig.suptitle(
        "ISO/IEC 27001:2022 Evidence Mapper: Manual Self-Assessment vs Live Telemetry Reality",
        fontsize=15,
        fontweight="bold",
        color="#0F172A",
        y=0.975,
    )
    fig.text(
        0.5,
        0.935,
        (
            f"10 Annex A Controls  |  Self-Assessed: {report.self_assessed_readiness_pct:.1f}% vs "
            f"Evidence-Verified: {report.evidence_verified_readiness_pct:.1f}% "
            f"(Audit Illusion Gap: -{report.audit_illusion_gap_pp:.1f} pp)  |  "
            f"Major NCs: {report.major_nc_count}  |  Zero Major NCs in {report.hours_to_zero_major_nc:.1f}h"
        ),
        ha="center",
        fontsize=10.3,
        color="#334155",
        fontweight="bold",
    )

    # --- Panel 1: Self-Assessed vs Evidence-Verified Score per Annex A Control ---
    ax1 = axes[0, 0]
    ax1.set_facecolor("#FFFFFF")
    ctrls = list(reversed(report.controls))
    y_pos = np.arange(len(ctrls))
    h = 0.36
    self_scores = [c.self_assessed_score for c in ctrls]
    ev_scores = [c.evidence_score for c in ctrls]
    ev_colors = [
        "#DC2626" if c.evidence_status == "MAJOR_NC" else ("#F59E0B" if c.evidence_status == "MINOR_NC" else "#059669")
        for c in ctrls
    ]

    ax1.barh(y_pos + h / 2, self_scores, height=h, color="#94A3B8", edgecolor="#334155", linewidth=0.5, label="Manual Self-Assessment (%)")
    bars_ev = ax1.barh(y_pos - h / 2, ev_scores, height=h, color=ev_colors, edgecolor="#0F172A", linewidth=0.6, label="Evidence-Verified (Red=Major NC, Amber=Minor, Green=Pass)")
    ax1.set_yticks(y_pos)
    ax1.set_yticklabels([f"{c.control_id}" for c in ctrls], fontsize=8.8, fontweight="bold")
    ax1.set_ylim(-1.55, len(ctrls) - 0.3)
    ax1.set_xlim(0, 118)
    ax1.set_xlabel("Compliance Score (%)", fontsize=9.5, color="#334155")
    ax1.set_title("1. The Audit Illusion Gap by Annex A Control", fontsize=11.5, fontweight="bold", color="#0F172A", pad=8)
    ax1.grid(True, axis="x")
    for bar, c in zip(bars_ev, ctrls):
        ax1.text(bar.get_width() + 1.5, bar.get_y() + bar.get_height() / 2, f"{c.evidence_score:.0f}%", va="center", ha="left", fontsize=7.8, fontweight="bold", color="#0F172A")
    ax1.legend(loc="lower center", fontsize=7.4, frameon=True, facecolor="#FFFFFF", framealpha=0.96)

    # --- Panel 2: Overall Readiness & Non-Conformity Breakdown ---
    ax2 = axes[0, 1]
    ax2.set_facecolor("#FFFFFF")
    post_major_readiness = next(
        (t.projected_readiness_pct for t in reversed(report.remediation_plan) if t.severity == "MAJOR_NC"),
        report.evidence_verified_readiness_pct,
    )
    final_readiness = report.remediation_plan[-1].projected_readiness_pct if report.remediation_plan else report.evidence_verified_readiness_pct
    stage_labels = ["Manual\nSelf-Assessment", "Evidence-Verified\n(Current State)", f"Post Major-NC\nSprint ({report.hours_to_zero_major_nc:.0f}h)", f"Full Remediation\n({report.total_remediation_hours:.0f}h)"]
    stage_vals = [report.self_assessed_readiness_pct, report.evidence_verified_readiness_pct, post_major_readiness, final_readiness]
    stage_colors = ["#64748B", "#DC2626", "#0284C7", "#059669"]

    bars2 = ax2.bar(stage_labels, stage_vals, color=stage_colors, width=0.54, edgecolor="#1E293B", linewidth=0.7)
    ax2.axhline(85.0, color="#059669", linestyle=":", linewidth=1.4, label="Target Audit Readiness (85%)")
    ax2.set_ylim(0, 118)
    ax2.set_ylabel("Overall Audit Readiness (%)", fontsize=9.5, color="#334155")
    ax2.set_title("2. Stage 2 Audit Readiness Trajectory", fontsize=11.5, fontweight="bold", color="#0F172A", pad=8)
    ax2.grid(True, axis="y")
    ax2.tick_params(axis="x", labelsize=8.5)
    for bar, val in zip(bars2, stage_vals):
        ax2.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 2.2, f"{val:.1f}%", ha="center", va="bottom", fontsize=9.2, fontweight="bold", color="#0F172A")
    ax2.legend(loc="upper left", fontsize=8.0, frameon=True, facecolor="#FFFFFF", framealpha=0.95)

    # --- Panel 3: Evidence Failure Rate by Operational Source System ---
    ax3 = axes[1, 0]
    ax3.set_facecolor("#FFFFFF")
    sys_list = list(reversed(report.system_failures))
    sys_names = [s.source_system for s in sys_list]
    sys_rates = [s.failure_rate_pct for s in sys_list]
    sys_colors = ["#DC2626" if r >= 20 else ("#F59E0B" if r >= 8 else "#059669") for r in sys_rates]

    bars3 = ax3.barh(sys_names, sys_rates, color=sys_colors, height=0.54, edgecolor="#1E293B", linewidth=0.7)
    ax3.set_xlim(0, max(max(sys_rates) * 1.38, 15.0))
    ax3.set_xlabel("Non-Compliant Evidence Records (%)", fontsize=9.5, color="#334155")
    ax3.set_title("3. Failing Evidence Density by Source System", fontsize=11.5, fontweight="bold", color="#0F172A", pad=8)
    ax3.grid(True, axis="x")
    for bar, s in zip(bars3, sys_list):
        ax3.text(bar.get_width() + 0.7, bar.get_y() + bar.get_height() / 2, f"{s.failure_rate_pct:.1f}% ({s.failing_records}/{s.total_records})", va="center", ha="left", fontsize=8.4, fontweight="bold", color="#0F172A")

    # --- Panel 4: Effort-to-Readiness Remediation Curve ---
    ax4 = axes[1, 1]
    ax4.set_facecolor("#FFFFFF")
    hrs_x = [0.0] + [t.cumulative_hours for t in report.remediation_plan]
    readiness_y = [report.evidence_verified_readiness_pct] + [t.projected_readiness_pct for t in report.remediation_plan]

    ax4.plot(hrs_x, readiness_y, color="#0284C7", linewidth=2.4, marker="o", markersize=6.5, label="Projected Audit Readiness (%)")
    ax4.axvline(report.hours_to_zero_major_nc, color="#DC2626", linestyle="--", linewidth=1.6, label=f"Zero Major NCs ({report.hours_to_zero_major_nc:.1f}h)")
    ax4.axhline(85.0, color="#059669", linestyle=":", linewidth=1.4, label="85% Readiness Threshold")

    for t in report.remediation_plan:
        if t.severity == "MAJOR_NC":
            ax4.annotate(
                t.control_id,
                (t.cumulative_hours, t.projected_readiness_pct),
                textcoords="offset points",
                xytext=(0, 8),
                ha="center",
                fontsize=7.8,
                fontweight="bold",
                color="#B91C1C",
            )

    ax4.set_title("4. Prioritized Remediation Effort vs Readiness Gain", fontsize=11.5, fontweight="bold", color="#0F172A", pad=8)
    ax4.set_xlabel("Cumulative Engineering & GRC Effort (Hours)", fontsize=9.5, color="#334155")
    ax4.set_ylabel("Audit Readiness (%)", fontsize=9.5, color="#334155")
    ax4.set_ylim(max(0.0, report.evidence_verified_readiness_pct - 10.0), 108.0)
    ax4.set_xlim(-1.0, report.total_remediation_hours + 3.0)
    ax4.grid(True)
    ax4.legend(loc="lower right", fontsize=8.0, frameon=True, facecolor="#FFFFFF", framealpha=0.95)

    plt.tight_layout(rect=[0.01, 0.01, 0.99, 0.91])
    fig.savefig(output_path, dpi=160, facecolor=fig.get_facecolor())
    plt.close(fig)
    return output_path
