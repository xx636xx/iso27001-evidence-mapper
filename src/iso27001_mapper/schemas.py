"""Pydantic v2 contracts for ISO/IEC 27001:2022 evidence mapping and audit readiness."""

from __future__ import annotations

from pydantic import BaseModel, Field


class ControlEvidenceResult(BaseModel):
    control_id: str
    control_title: str
    domain: str
    source_system: str
    self_assessed_status: str  # PASS | PARTIAL | FAIL
    self_assessed_score: float = Field(ge=0.0, le=100.0)
    evidence_status: str  # PASS | MINOR_NC | MAJOR_NC
    evidence_score: float = Field(ge=0.0, le=100.0)
    illusion_gap_pp: float
    total_checked: int
    passing_items: int
    failing_items: int
    evidence_summary: str
    remediation_action: str
    effort_hours: float = Field(ge=0.0)


class RemediationTask(BaseModel):
    priority_rank: int
    control_id: str
    control_title: str
    severity: str  # MAJOR_NC | MINOR_NC
    effort_hours: float
    readiness_gain_pp: float
    efficiency_score: float
    action: str
    cumulative_hours: float
    projected_readiness_pct: float


class SystemFailureSummary(BaseModel):
    source_system: str
    total_records: int
    failing_records: int
    failure_rate_pct: float


class AuditReadinessReport(BaseModel):
    evidence_bundle_sha256: str
    controls_evaluated: int
    self_assessed_readiness_pct: float
    evidence_verified_readiness_pct: float
    audit_illusion_gap_pp: float
    pass_count: int
    minor_nc_count: int
    major_nc_count: int
    stage2_certification_verdict: str
    total_remediation_hours: float
    hours_to_zero_major_nc: float
    controls: list[ControlEvidenceResult]
    remediation_plan: list[RemediationTask]
    system_failures: list[SystemFailureSummary]
