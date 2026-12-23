import uuid
from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field


class EndpointBase(BaseModel):
    hostname: str
    serial_number: Optional[str] = None
    os_version: Optional[str] = None
    username: Optional[str] = None
    ip_address: Optional[str] = None
    location: Optional[str] = None


class EndpointCreate(EndpointBase):
    owner_user_id: Optional[uuid.UUID] = None


class EndpointUpdate(BaseModel):
    hostname: Optional[str] = None
    os_version: Optional[str] = None
    username: Optional[str] = None
    ip_address: Optional[str] = None
    location: Optional[str] = None
    owner_user_id: Optional[uuid.UUID] = None


class AgentSummary(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    product_name: str
    status: str
    version: Optional[str] = None
    last_seen: Optional[datetime] = None
    agent_group: Optional[str] = None


class ComplianceSummary(BaseModel):
    model_config = {"from_attributes": True}

    status: str
    edr_installed: bool
    edr_version_ok: bool
    dlp_installed: bool
    dlp_version_ok: bool
    wss_installed: bool = False
    wss_version_ok: bool = False
    disk_encrypted: Optional[bool] = None
    device_control_enabled: Optional[bool] = None
    agent_presence: dict[str, bool] = Field(default_factory=dict)
    last_evaluated: datetime


class OwnerSummary(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    full_name: str
    email: str
    department: Optional[str] = None


class EndpointResponse(EndpointBase):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    last_seen: Optional[datetime] = None
    last_reboot: Optional[datetime] = None
    all_ips: Optional[str] = None
    external_ip: Optional[str] = None
    risk_score: float
    risk_score_override: Optional[float] = None
    risk_score_note: Optional[str] = None
    tags: Optional[str] = None
    source: Optional[str] = None
    puppet_managed: bool = False
    puppet_last_seen: Optional[datetime] = None
    agent_connection_health: Optional[dict] = None
    lifecycle_state: str = "active"
    lifecycle_reason: Optional[str] = None
    lifecycle_changed_at: Optional[datetime] = None
    lifecycle_changed_by: Optional[str] = None
    owner_user_id: Optional[uuid.UUID] = None
    owner_assignment_source: Optional[str] = None
    owner_assignment_confidence: Optional[float] = None
    owner_assignment_evidence: Optional[str] = None
    owner_assigned_at: Optional[datetime] = None
    owner: Optional[OwnerSummary] = None
    agents: list[AgentSummary] = []
    compliance_status: Optional[ComplianceSummary] = None
    compliance_excluded: bool = False
    excluded_agents: list[str] = Field(default_factory=list)
    compliance_exclusion_reason: Optional[str] = None
    compliance_exclusion_changed_at: Optional[datetime] = None
    compliance_exclusion_changed_by: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class AgentDetail(BaseModel):
    installed: bool
    status: Optional[str] = None
    version: Optional[str] = None
    last_seen: Optional[datetime] = None
    disk_encrypted: Optional[bool] = None
    encryption_status: Optional[str] = None
    device_control_enabled: Optional[bool] = None
    agent_group: Optional[str] = None
    agent_state: Optional[str] = None


class EndpointDetail(EndpointResponse):
    agents: list[AgentSummary] = []
    compliance_status: Optional[ComplianceSummary] = None
    # Per-product breakdown for the detail panel
    sentinelone: AgentDetail = AgentDetail(installed=False)
    symantec_dlp: AgentDetail = AgentDetail(installed=False)
    symantec_wss: AgentDetail = AgentDetail(installed=False)
