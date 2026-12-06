from datetime import datetime
from decimal import Decimal
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, EmailStr, Field


# ---------------------------------------------------------------------
# Authentication Schemas
# ---------------------------------------------------------------------
class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=100)
    password: str = Field(..., min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user_id: int
    username: str
    role: str


class UserProfile(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    user_id: int
    username: str
    email: str
    role_id: int
    role: str
    is_active: bool
    created_at: datetime


# ---------------------------------------------------------------------
# Relationship Briefs
# ---------------------------------------------------------------------
class IndicatorBrief(BaseModel):
    indicator_id: int
    indicator_type: str
    indicator_value: str
    indicator_hash: Optional[str] = None
    status: Optional[str] = None
    relationship_type: Optional[str] = None
    confidence: Optional[Decimal] = None


class CampaignBrief(BaseModel):
    campaign_id: int
    campaign_name: str
    threat_actor: Optional[str] = None
    status: Optional[str] = None
    relationship_notes: Optional[str] = None


# ---------------------------------------------------------------------
# Incident Schemas
# ---------------------------------------------------------------------
class IncidentCreate(BaseModel):
    title: str = Field(..., min_length=3, max_length=255)
    description: Optional[str] = None
    category_id: int = Field(..., ge=1)
    source_id: Optional[int] = Field(default=None, ge=1)
    incident_ref: Optional[str] = Field(default=None, max_length=50)
    incident_date: Optional[datetime] = None
    state_name: Optional[str] = Field(default=None, max_length=100)
    district_name: Optional[str] = Field(default=None, max_length=100)
    financial_loss: Optional[Decimal] = Field(default=None, ge=0)
    severity: str = Field(..., description="LOW, MEDIUM, HIGH, or CRITICAL")
    status: str = Field(default="NEW", description="NEW, OPEN, UNDER_INVESTIGATION, RESOLVED, CLOSED")
    indicator_ids: Optional[List[int]] = None
    campaign_ids: Optional[List[int]] = None


class IncidentStatusUpdate(BaseModel):
    status: str = Field(..., min_length=2, max_length=30)


class IncidentOut(BaseModel):
    incident_id: int
    incident_ref: str
    title: str
    description: Optional[str] = None
    category_id: int
    category_name: Optional[str] = None
    source_id: Optional[int] = None
    incident_date: Optional[datetime] = None
    state_name: Optional[str] = None
    district_name: Optional[str] = None
    financial_loss: Optional[Decimal] = None
    severity: str
    status: str
    created_at: datetime
    updated_at: datetime
    indicators: List[IndicatorBrief] = []
    campaigns: List[CampaignBrief] = []


class IncidentListResponse(BaseModel):
    page: int
    limit: int
    total_records: int
    total_pages: int
    has_next: bool
    has_prev: bool
    items: List[IncidentOut]


# ---------------------------------------------------------------------
# Indicator Query Schemas
# ---------------------------------------------------------------------
class IndicatorDetail(BaseModel):
    indicator_id: int
    indicator_type: str
    indicator_value: str
    indicator_hash: Optional[str] = None
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    status: Optional[str] = None
    created_at: datetime
    linked_incidents: List[Dict[str, Any]] = []


# ---------------------------------------------------------------------
# Analytics Schemas
# ---------------------------------------------------------------------
class StatsOverview(BaseModel):
    total_incidents: int
    total_indicators: int
    total_campaigns: int
    incidents_by_status: Dict[str, int]
    recent_activity: List[Dict[str, Any]] = []


class CategoryStat(BaseModel):
    category_id: int
    category_name: str
    incident_count: int


class MonthlyStat(BaseModel):
    month: str
    incident_count: int


# ---------------------------------------------------------------------
# Public URL Check Schemas
# ---------------------------------------------------------------------
class UrlCheckRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, description="URL to look up. Scheme is optional.")


class UrlReportRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, description="Malicious URL to add to the threat database.")
    threat_type: Optional[str] = Field(
        default="phishing",
        max_length=100,
        description="Category such as phishing, malware_download, scam, or suspicious.",
    )
    tags: Optional[str] = Field(
        default=None,
        max_length=500,
        description="Optional comma-separated tags or short context.",
    )
