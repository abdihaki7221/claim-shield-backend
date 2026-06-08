"""
ClaimShield AI — Database Models
Complete data model for multi-tenant, role-based fraud detection platform.
"""
from sqlalchemy import (
    Column, String, Integer, Float, Boolean, DateTime, Text,
    ForeignKey, UniqueConstraint, Index, JSON
)
from sqlalchemy.orm import relationship
from datetime import datetime, timedelta
import uuid

from shared.models.database import Base


def gen_id():
    return str(uuid.uuid4())


# ═══════════════════════════════════════════
# ORGANIZATIONS (multi-tenant)
# ═══════════════════════════════════════════

class Organization(Base):
    __tablename__ = "organizations"

    id = Column(String, primary_key=True, default=gen_id)
    name = Column(String, nullable=False)
    slug = Column(String, unique=True, nullable=False, index=True)
    industry = Column(String, default="insurance")       # insurance, hospital, government
    logo_url = Column(String, nullable=True)
    website = Column(String, nullable=True)
    phone = Column(String, nullable=True)
    address = Column(String, nullable=True)
    county = Column(String, nullable=True)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    users = relationship("User", back_populates="organization", cascade="all, delete")
    subscription = relationship("Subscription", back_populates="organization", uselist=False, cascade="all, delete")
    scans = relationship("Scan", back_populates="organization", cascade="all, delete")


# ═══════════════════════════════════════════
# USERS & ROLES
# ═══════════════════════════════════════════

class User(Base):
    __tablename__ = "users"

    id = Column(String, primary_key=True, default=gen_id)
    email = Column(String, unique=True, nullable=False, index=True)
    name = Column(String, nullable=True)
    hashed_password = Column(String, nullable=True)       # null for OAuth-only users
    image = Column(String, nullable=True)
    phone = Column(String, nullable=True)

    # Role & Org
    role = Column(String, default="user")                 # super_admin, org_admin, analyst, user
    organization_id = Column(String, ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True)

    # Auth
    auth_provider = Column(String, default="email")       # email, google
    google_id = Column(String, nullable=True, unique=True)
    is_active = Column(Boolean, default=True)
    email_verified = Column(Boolean, default=False)
    last_login = Column(DateTime, nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    organization = relationship("Organization", back_populates="users")
    payments = relationship("Payment", back_populates="user", cascade="all, delete")
    audit_logs = relationship("AuditLog", back_populates="user", cascade="all, delete")


# ═══════════════════════════════════════════
# PLANS & SUBSCRIPTIONS (configurable from admin)
# ═══════════════════════════════════════════

class Plan(Base):
    """Pricing plans — configurable from admin portal."""
    __tablename__ = "plans"

    id = Column(String, primary_key=True, default=gen_id)
    code = Column(String, unique=True, nullable=False)     # free_trial, starter, professional, enterprise
    name = Column(String, nullable=False)
    price = Column(Float, default=0)                       # KSh per month
    currency = Column(String, default="KES")
    claims_limit = Column(Integer, default=1000)
    features = Column(JSON, default=list)                  # ["Basic anomaly detection", "Rules engine", ...]
    trial_days = Column(Integer, default=0)                # 14 for free_trial
    is_active = Column(Boolean, default=True)
    sort_order = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class Subscription(Base):
    __tablename__ = "subscriptions"

    id = Column(String, primary_key=True, default=gen_id)
    organization_id = Column(String, ForeignKey("organizations.id", ondelete="CASCADE"), unique=True, nullable=False)
    plan_id = Column(String, ForeignKey("plans.id"), nullable=True)
    plan_code = Column(String, default="free_trial")
    status = Column(String, default="active")              # active, cancelled, expired, past_due
    trial_ends_at = Column(DateTime, nullable=True)
    current_period_start = Column(DateTime, default=datetime.utcnow)
    current_period_end = Column(DateTime, nullable=True)
    claims_used = Column(Integer, default=0)
    claims_limit = Column(Integer, default=1000)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    organization = relationship("Organization", back_populates="subscription")


# ═══════════════════════════════════════════
# SCANS & CLAIMS
# ═══════════════════════════════════════════

class Scan(Base):
    __tablename__ = "scans"

    id = Column(String, primary_key=True, default=gen_id)
    organization_id = Column(String, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    uploaded_by = Column(String, ForeignKey("users.id"), nullable=True)
    file_name = Column(String)
    file_size = Column(Integer, default=0)
    total_claims = Column(Integer, default=0)
    flagged_claims = Column(Integer, default=0)
    critical_claims = Column(Integer, default=0)
    amount_at_risk = Column(Float, default=0)
    estimated_savings = Column(Float, default=0)
    model_accuracy = Column(Float, default=0)
    status = Column(String, default="processing")
    created_at = Column(DateTime, default=datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)

    organization = relationship("Organization", back_populates="scans")
    claims = relationship("Claim", back_populates="scan", cascade="all, delete")


class Claim(Base):
    __tablename__ = "claims"

    id = Column(String, primary_key=True, default=gen_id)
    scan_id = Column(String, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    claim_ref = Column(String, index=True)
    patient_id = Column(String)
    patient_age = Column(Integer, nullable=True)
    patient_gender = Column(String, nullable=True)
    facility_name = Column(String)
    facility_level = Column(Integer)
    county = Column(String)
    procedure_code = Column(String)
    procedure_name = Column(String)
    icd11_code = Column(String, nullable=True)
    amount = Column(Float)
    billed_amount = Column(Float, nullable=True)
    claim_date = Column(String)
    admission_date = Column(String, nullable=True)
    discharge_date = Column(String, nullable=True)
    length_of_stay = Column(Integer, default=0)
    submission_hour = Column(Integer, nullable=True)
    risk_score = Column(Float, default=0)
    risk_level = Column(String, default="low")
    status = Column(String, default="pending")
    anomaly_type = Column(String, nullable=True)
    anomaly_detail = Column(String, nullable=True)
    rule_violations = Column(Text, nullable=True)          # JSON
    ai_report = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    scan = relationship("Scan", back_populates="claims")


# ═══════════════════════════════════════════
# PAYMENTS
# ═══════════════════════════════════════════

class Payment(Base):
    __tablename__ = "payments"

    id = Column(String, primary_key=True, default=gen_id)
    user_id = Column(String, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    organization_id = Column(String, ForeignKey("organizations.id"), nullable=True)
    amount = Column(Float)
    currency = Column(String, default="KES")
    method = Column(String)                                # mpesa, card, bank_transfer
    status = Column(String, default="pending")             # pending, completed, failed
    reference = Column(String, nullable=True)
    plan_code = Column(String, nullable=True)
    mpesa_phone = Column(String, nullable=True)
    mpesa_receipt = Column(String, nullable=True)
    mpesa_checkout_id = Column(String, nullable=True)
    metadata_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)

    user = relationship("User", back_populates="payments")


# ═══════════════════════════════════════════
# AUDIT LOG
# ═══════════════════════════════════════════

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(String, primary_key=True, default=gen_id)
    user_id = Column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action = Column(String, nullable=False)                # login, scan_created, claim_updated, plan_changed, etc.
    resource_type = Column(String, nullable=True)          # user, scan, claim, subscription
    resource_id = Column(String, nullable=True)
    details = Column(Text, nullable=True)                  # JSON
    ip_address = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User", back_populates="audit_logs")


# ═══════════════════════════════════════════
# INTEGRATION CONFIG (third-party API webhooks)
# ═══════════════════════════════════════════

class IntegrationConfig(Base):
    """Per-organization API integration settings."""
    __tablename__ = "integration_configs"

    id = Column(String, primary_key=True, default=gen_id)
    organization_id = Column(String, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    is_enabled = Column(Boolean, default=False)
    client_id = Column(String, nullable=True)              # auto-generated, shared with org
    client_secret = Column(String, nullable=True)           # auto-generated, shared with org

    # API endpoints configured by the organization
    claim_update_url = Column(String, nullable=True)        # POST — called when claim status changes
    claim_update_method = Column(String, default="POST")    # POST, PUT, PATCH
    custom_headers = Column(JSON, nullable=True)            # extra headers the org wants sent
    auth_type = Column(String, default="basic")             # basic, bearer, api_key

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class WebhookLog(Base):
    """Log of every outbound webhook call to third-party APIs."""
    __tablename__ = "webhook_logs"

    id = Column(String, primary_key=True, default=gen_id)
    organization_id = Column(String, ForeignKey("organizations.id"), nullable=False)
    claim_id = Column(String, nullable=True)
    url = Column(String, nullable=True)
    method = Column(String, nullable=True)
    request_body = Column(Text, nullable=True)
    response_status = Column(Integer, nullable=True)
    response_body = Column(Text, nullable=True)
    success = Column(Boolean, default=False)
    error_message = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
