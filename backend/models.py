from datetime import datetime
from decimal import Decimal
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    JSON,
    Numeric,
    SmallInteger,
    String,
    Text,
    func,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class Role(Base):
    __tablename__ = "roles"

    role_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    role_name: Mapped[str] = mapped_column(String(50), unique=True, nullable=False)
    description: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), nullable=False)

    users: Mapped[List["User"]] = relationship("User", back_populates="role")


class User(Base):
    __tablename__ = "users"

    user_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role_id: Mapped[int] = mapped_column(Integer, ForeignKey("roles.role_id", onupdate="CASCADE", ondelete="RESTRICT"), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), nullable=False)

    role: Mapped["Role"] = relationship("Role", back_populates="users", lazy="joined")
    audit_logs: Mapped[List["AuditLog"]] = relationship("AuditLog", back_populates="user")


class AuditLog(Base):
    __tablename__ = "audit_log"

    audit_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    user_id: Mapped[Optional[int]] = mapped_column(BigInteger, ForeignKey("users.user_id", onupdate="CASCADE", ondelete="SET NULL"), nullable=True, index=True)
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    entity_type: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    entity_id: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    details: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), nullable=False, index=True)

    user: Mapped[Optional["User"]] = relationship("User", back_populates="audit_logs")


class CrimeCategory(Base):
    __tablename__ = "crime_categories"

    category_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    category_name: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    it_act_section: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), nullable=False)

    incidents: Mapped[List["Incident"]] = relationship("Incident", back_populates="category")


class ThreatSource(Base):
    __tablename__ = "threat_sources"

    source_id: Mapped[int] = mapped_column(SmallInteger, primary_key=True, autoincrement=True)
    source_name: Mapped[str] = mapped_column(String(50), unique=True, nullable=False)
    source_type: Mapped[str] = mapped_column(String(30), nullable=False)
    source_url: Mapped[str] = mapped_column(String(500), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), nullable=False)

    incidents: Mapped[List["Incident"]] = relationship("Incident", back_populates="source")


class IncidentIndicator(Base):
    __tablename__ = "incident_indicators"

    incident_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("incidents.incident_id", onupdate="CASCADE", ondelete="CASCADE"), primary_key=True)
    indicator_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("indicators.indicator_id", onupdate="CASCADE", ondelete="CASCADE"), primary_key=True)
    relationship_type: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    confidence: Mapped[Optional[Decimal]] = mapped_column(Numeric(5, 2), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), nullable=False)

    incident: Mapped["Incident"] = relationship("Incident", back_populates="incident_indicators")
    indicator: Mapped["Indicator"] = relationship("Indicator", back_populates="incident_indicators")


class IncidentCampaign(Base):
    __tablename__ = "incident_campaigns"

    incident_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("incidents.incident_id", onupdate="CASCADE", ondelete="CASCADE"), primary_key=True)
    campaign_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("campaigns.campaign_id", onupdate="CASCADE", ondelete="CASCADE"), primary_key=True)
    relationship_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), nullable=False)

    incident: Mapped["Incident"] = relationship("Incident", back_populates="incident_campaigns")
    campaign: Mapped["Campaign"] = relationship("Campaign", back_populates="incident_campaigns")


class Incident(Base):
    __tablename__ = "incidents"

    incident_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    incident_ref: Mapped[str] = mapped_column(String(50), unique=True, nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    category_id: Mapped[int] = mapped_column(Integer, ForeignKey("crime_categories.category_id", onupdate="CASCADE", ondelete="RESTRICT"), nullable=False)
    source_id: Mapped[Optional[int]] = mapped_column(SmallInteger, ForeignKey("threat_sources.source_id", onupdate="CASCADE", ondelete="SET NULL"), nullable=True)
    incident_date: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    state_name: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    district_name: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    financial_loss: Mapped[Optional[Decimal]] = mapped_column(Numeric(15, 2), nullable=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), onupdate=func.now(), nullable=False)

    category: Mapped["CrimeCategory"] = relationship("CrimeCategory", back_populates="incidents", lazy="joined")
    source: Mapped[Optional["ThreatSource"]] = relationship("ThreatSource", back_populates="incidents", lazy="joined")
    incident_indicators: Mapped[List["IncidentIndicator"]] = relationship("IncidentIndicator", back_populates="incident", cascade="all, delete-orphan")
    incident_campaigns: Mapped[List["IncidentCampaign"]] = relationship("IncidentCampaign", back_populates="incident", cascade="all, delete-orphan")


class Indicator(Base):
    __tablename__ = "indicators"

    indicator_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    indicator_type: Mapped[str] = mapped_column(String(30), nullable=False)
    indicator_value: Mapped[str] = mapped_column(Text, nullable=False)
    indicator_hash: Mapped[Optional[str]] = mapped_column(String(64), unique=True, nullable=True)
    first_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    status: Mapped[Optional[str]] = mapped_column(String(30), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), nullable=False)

    incident_indicators: Mapped[List["IncidentIndicator"]] = relationship("IncidentIndicator", back_populates="indicator", cascade="all, delete-orphan")


class Campaign(Base):
    __tablename__ = "campaigns"

    campaign_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    campaign_name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    first_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    threat_actor: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    status: Mapped[Optional[str]] = mapped_column(String(30), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), nullable=False)

    incident_campaigns: Mapped[List["IncidentCampaign"]] = relationship("IncidentCampaign", back_populates="campaign", cascade="all, delete-orphan")
