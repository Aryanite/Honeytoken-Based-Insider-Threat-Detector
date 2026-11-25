"""Pydantic v2 request and response schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

TokenType = Literal["file_decoy", "credential_file", "db_decoy", "web_decoy"]
TokenCategory = Literal["file_decoy", "financial_file", "credential_file", "db_decoy", "web_decoy"]
EventType = Literal[
    "read", "open", "modify", "move", "delete", "query", "http_request", "enumerate"
]
EventSource = Literal["file_watcher", "db_wrapper", "web_decoy", "api", "simulator"]
IncidentStatus = Literal["open", "investigating", "resolved", "false_positive"]
AlertStatus = Literal["open", "acknowledged", "resolved", "false_positive"]


class HoneytokenCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    token_type: TokenType
    category: TokenCategory | None = None
    expires_at: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class HoneytokenOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    token_type: str
    category: str
    status: str
    sensitivity: float
    marker_id: str
    artifact_preview: str
    expires_at: datetime | None
    created_by: str
    created_at: datetime


class DeployRequest(BaseModel):
    target_path: str = Field(..., min_length=1, max_length=512)
    host_id: str = Field(default="localhost", max_length=128)
    assigned_identity: str | None = Field(default=None, max_length=128)


class DeploymentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    token_id: str
    target_type: str
    target_path: str
    host_id: str
    assigned_identity: str | None
    status: str
    deployed_at: datetime


class EventIngestIn(BaseModel):
    token_id: str = Field(..., min_length=1, max_length=64)
    event_type: EventType
    identity: str = Field(default="unknown", min_length=1, max_length=128)
    host_id: str | None = Field(default=None, max_length=128)
    source_ip: str | None = Field(default=None, max_length=64)
    process: str | None = Field(default=None, max_length=128)
    source: EventSource = "api"
    source_ts: datetime | None = None
    synthetic: bool = False
    details: dict[str, Any] = Field(default_factory=dict)


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    ts_utc: datetime
    source_ts: datetime | None
    token_id: str
    event_type: str
    identity: str
    host_id: str | None
    source_ip: str | None
    process: str | None
    source: str
    synthetic: bool
    suppressed: bool
    suppression_reason: str | None
    raw_hash: str


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    incident_id: str
    token_id: str
    title: str
    severity: str
    risk_score: float
    status: str
    dedupe_key: str
    hit_count: int
    first_seen_utc: datetime
    last_seen_utc: datetime
    acknowledged_by: str | None
    acknowledged_at: datetime | None
    synthetic: bool
    created_at: datetime


class AlertStatusUpdate(BaseModel):
    status: AlertStatus


class IngestResultOut(BaseModel):
    event_id: str
    incident_id: str
    alert_id: str | None
    risk_score: float
    severity_band: str
    rules_fired: list[str]


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    identity: str
    host_id: str | None
    status: str
    first_seen_utc: datetime
    last_seen_utc: datetime
    risk_score: float
    severity_band: str
    confidence: str
    suppressed: bool
    synthetic: bool


class NoteCreate(BaseModel):
    body: str = Field(..., min_length=1, max_length=2000)
    is_false_positive_tag: bool = False


class NoteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    incident_id: str
    author: str
    body: str
    is_false_positive_tag: bool
    created_at: datetime


class RuleHitOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    event_id: str
    rule_id: str
    rule_name: str
    severity: str
    details: dict[str, Any]
    ts_utc: datetime


class IncidentDetailOut(IncidentOut):
    explanation: list[dict[str, Any]]
    alternative_explanations: list[str]
    events: list[EventOut]
    rule_hits: list[RuleHitOut]
    notes: list[NoteOut]


class IncidentStatusUpdate(BaseModel):
    status: IncidentStatus
