"""
ClaimShield AI — Admin Service
Super admin portal: org management, user management, plan config, roles, audit.
"""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy import func
from datetime import datetime
import uuid

from shared.models.database import get_db
from shared.models.models import (
    User, Organization, Subscription, Plan, Scan, Claim, Payment, AuditLog
)
from shared.utils.auth import (
    get_current_user, require_admin, require_org_admin,
    hash_password, user_to_dict
)

router = APIRouter(prefix="/api/admin", tags=["Admin Service"])


# ─── Admin Dashboard ───

@router.get("/dashboard")
async def admin_dashboard(
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Super admin overview — all orgs, users, revenue."""
    total_orgs = db.query(func.count(Organization.id)).scalar()
    total_users = db.query(func.count(User.id)).scalar()
    total_scans = db.query(func.count(Scan.id)).scalar()
    total_claims = db.query(func.count(Claim.id)).scalar()
    total_revenue = db.query(func.sum(Payment.amount)).filter(Payment.status == "completed").scalar() or 0

    # Orgs by plan
    plan_dist = {}
    subs = db.query(Subscription.plan_code, func.count(Subscription.id)).group_by(Subscription.plan_code).all()
    for code, count in subs:
        plan_dist[code] = count

    # Recent orgs
    recent_orgs = db.query(Organization).order_by(Organization.created_at.desc()).limit(10).all()

    # Recent payments
    recent_payments = db.query(Payment).filter(Payment.status == "completed").order_by(Payment.created_at.desc()).limit(10).all()

    return {
        "stats": {
            "total_organizations": total_orgs,
            "total_users": total_users,
            "total_scans": total_scans,
            "total_claims": total_claims,
            "total_revenue": total_revenue,
        },
        "plan_distribution": plan_dist,
        "recent_organizations": [
            {"id": o.id, "name": o.name, "slug": o.slug, "industry": o.industry,
             "is_active": o.is_active, "created_at": o.created_at.isoformat()}
            for o in recent_orgs
        ],
        "recent_payments": [
            {"id": p.id, "amount": p.amount, "method": p.method, "plan_code": p.plan_code,
             "status": p.status, "created_at": p.created_at.isoformat()}
            for p in recent_payments
        ],
    }


# ─── Organization Management ───

@router.get("/organizations")
async def list_organizations(
    page: int = 1, limit: int = 20,
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """List all onboarded organizations."""
    total = db.query(func.count(Organization.id)).scalar()
    orgs = db.query(Organization).order_by(Organization.created_at.desc()).offset((page-1)*limit).limit(limit).all()

    results = []
    for o in orgs:
        user_count = db.query(func.count(User.id)).filter(User.organization_id == o.id).scalar()
        sub = db.query(Subscription).filter(Subscription.organization_id == o.id).first()
        results.append({
            "id": o.id, "name": o.name, "slug": o.slug, "industry": o.industry,
            "is_active": o.is_active, "user_count": user_count,
            "plan": sub.plan_code if sub else "none",
            "claims_used": sub.claims_used if sub else 0,
            "created_at": o.created_at.isoformat(),
        })

    return {"organizations": results, "total": total, "page": page}


@router.patch("/organizations/{org_id}")
async def update_organization(
    org_id: str, updates: dict,
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Update org details (activate/deactivate, change name, etc.)."""
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if not org:
        raise HTTPException(404, "Organization not found")

    allowed = {"name", "industry", "is_active", "phone", "address", "county", "website"}
    for key, val in updates.items():
        if key in allowed:
            setattr(org, key, val)
    db.commit()

    return {"success": True, "organization": {"id": org.id, "name": org.name, "is_active": org.is_active}}


# ─── User Management ───

@router.get("/users")
async def list_users(
    page: int = 1, limit: int = 50, role: str = None, org_id: str = None,
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """List all users with filtering."""
    q = db.query(User)
    if role:
        q = q.filter(User.role == role)
    if org_id:
        q = q.filter(User.organization_id == org_id)

    total = q.count()
    users = q.order_by(User.created_at.desc()).offset((page-1)*limit).limit(limit).all()

    return {
        "users": [user_to_dict(u) for u in users],
        "total": total, "page": page,
    }


@router.post("/users")
async def create_admin_user(
    data: dict,
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Create a new admin user."""
    email = data.get("email", "").strip().lower()
    password = data.get("password", "")
    name = data.get("name", "")
    role = data.get("role", "org_admin")  # super_admin, org_admin, analyst

    if role not in ("super_admin", "org_admin", "analyst", "user"):
        raise HTTPException(400, "Invalid role")
    if not email or not password:
        raise HTTPException(400, "Email and password required")

    existing = db.query(User).filter(User.email == email).first()
    if existing:
        raise HTTPException(400, "Email already registered")

    new_user = User(
        id=str(uuid.uuid4()), email=email, name=name,
        hashed_password=hash_password(password),
        role=role, organization_id=data.get("organization_id"),
        is_active=True, email_verified=True,
    )
    db.add(new_user)
    db.commit()

    return {"success": True, "user": user_to_dict(new_user)}


@router.patch("/users/{user_id}/role")
async def update_user_role(
    user_id: str, data: dict,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Change a user's role."""
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(404, "User not found")

    new_role = data.get("role")
    if new_role not in ("super_admin", "org_admin", "analyst", "user"):
        raise HTTPException(400, "Invalid role")

    target.role = new_role
    db.commit()

    return {"success": True, "user_id": user_id, "role": new_role}


@router.patch("/users/{user_id}/status")
async def toggle_user_status(
    user_id: str, data: dict,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Activate/deactivate a user."""
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(404, "User not found")

    target.is_active = data.get("is_active", True)
    db.commit()
    return {"success": True, "user_id": user_id, "is_active": target.is_active}


# ─── Plan Configuration (from portal) ───

@router.get("/plans")
async def list_plans(user: User = Depends(require_admin), db: Session = Depends(get_db)):
    """List all pricing plans."""
    plans = db.query(Plan).order_by(Plan.sort_order).all()
    return {
        "plans": [
            {"id": p.id, "code": p.code, "name": p.name, "price": p.price,
             "currency": p.currency, "claims_limit": p.claims_limit,
             "features": p.features, "trial_days": p.trial_days,
             "is_active": p.is_active, "sort_order": p.sort_order}
            for p in plans
        ]
    }


@router.post("/plans")
async def create_plan(data: dict, user: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Create a new pricing plan."""
    plan = Plan(
        id=str(uuid.uuid4()),
        code=data["code"], name=data["name"],
        price=data.get("price", 0), currency=data.get("currency", "KES"),
        claims_limit=data.get("claims_limit", 1000),
        features=data.get("features", []),
        trial_days=data.get("trial_days", 0),
        is_active=data.get("is_active", True),
        sort_order=data.get("sort_order", 0),
    )
    db.add(plan)
    db.commit()
    return {"success": True, "plan_id": plan.id}


@router.patch("/plans/{plan_id}")
async def update_plan(
    plan_id: str, data: dict,
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Update plan pricing, limits, features from the admin portal."""
    plan = db.query(Plan).filter(Plan.id == plan_id).first()
    if not plan:
        raise HTTPException(404, "Plan not found")

    allowed = {"name", "price", "claims_limit", "features", "trial_days", "is_active", "sort_order", "currency"}
    for key, val in data.items():
        if key in allowed:
            setattr(plan, key, val)
    db.commit()

    return {"success": True, "plan": {"id": plan.id, "code": plan.code, "name": plan.name, "price": plan.price}}


# ─── Audit Log ───

@router.get("/audit-log")
async def get_audit_log(
    page: int = 1, limit: int = 50, action: str = None,
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """View system audit log."""
    q = db.query(AuditLog)
    if action:
        q = q.filter(AuditLog.action == action)

    total = q.count()
    logs = q.order_by(AuditLog.created_at.desc()).offset((page-1)*limit).limit(limit).all()

    return {
        "logs": [
            {"id": l.id, "user_id": l.user_id, "action": l.action,
             "resource_type": l.resource_type, "resource_id": l.resource_id,
             "details": l.details, "created_at": l.created_at.isoformat()}
            for l in logs
        ],
        "total": total, "page": page,
    }
