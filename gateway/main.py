"""
ClaimShield AI — API Gateway
Main entry point. Mounts all microservice routers.
Handles CORS, startup DB init, and admin seeding.
"""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager

from shared.config import settings
from shared.models.database import init_db, SessionLocal
from shared.models.models import User, Plan, Organization, Subscription
from shared.utils.auth import hash_password

# Import service routers
from services.auth.routes import router as auth_router
from services.admin.routes import router as admin_router
from services.billing.routes import router as billing_router
from services.fraud.routes import router as fraud_router
from services.notification.routes import router as notification_router
from services.integration.routes import router as integration_router


def seed_admin_and_plans(db):
    """Seed super admin user and default plans on first startup."""

    # ── Seed default plans (configurable from admin portal later) ──
    default_plans = [
        {"code": "free_trial", "name": "Free Trial", "price": 0, "claims_limit": 1000,
         "trial_days": 14, "sort_order": 0,
         "features": ["Basic anomaly detection", "Rules engine", "250 demo claims"]},
        {"code": "starter", "name": "Starter", "price": 50000, "claims_limit": 10000,
         "sort_order": 1,
         "features": ["Full anomaly detection", "Rules engine", "Email support", "Monthly reports"]},
        {"code": "professional", "name": "Professional", "price": 150000, "claims_limit": 100000,
         "sort_order": 2,
         "features": ["Full ML + Rules engine", "AI investigation briefs", "Real-time API", "Priority support", "Custom model training", "Provider risk reports", "Executive summaries"]},
    ]

    for plan_data in default_plans:
        existing = db.query(Plan).filter(Plan.code == plan_data["code"]).first()
        if not existing:
            import uuid
            plan = Plan(id=str(uuid.uuid4()), **plan_data)
            db.add(plan)
            print(f"  Created plan: {plan_data['name']} (KSh {plan_data['price']:,})")

    # ── Seed super admin ──
    admin_email = settings.ADMIN_EMAIL
    admin = db.query(User).filter(User.email == admin_email).first()

    if not admin:
        import uuid
        from datetime import datetime, timedelta

        # Create admin org
        org_id = str(uuid.uuid4())
        org = Organization(
            id=org_id, name="ClaimShield Admin", slug="claimshield-admin",
            industry="platform"
        )
        db.add(org)
        db.flush()

        # Create admin user with hashed password
        admin = User(
            id=str(uuid.uuid4()),
            email=admin_email,
            name="Super Admin",
            hashed_password=hash_password(settings.ADMIN_PASSWORD),
            role="super_admin",
            organization_id=org_id,
            is_active=True,
            email_verified=True,
            auth_provider="email",
        )
        db.add(admin)
        db.flush()

        # Admin gets enterprise subscription
        enterprise_plan = db.query(Plan).filter(Plan.code == "enterprise").first()
        sub = Subscription(
            id=str(uuid.uuid4()),
            organization_id=org_id,
            plan_code="enterprise",
            plan_id=enterprise_plan.id if enterprise_plan else None,
            status="active",
            claims_limit=999999,
            current_period_end=datetime.utcnow() + timedelta(days=365*10),
        )
        db.add(sub)

        print(f"  Created super admin: {admin_email}")
    else:
        # Ensure admin password is current and account is verified
        admin.hashed_password = hash_password(settings.ADMIN_PASSWORD)
        admin.email_verified = True
        admin.is_active = True
        print(f"  Super admin exists: {admin_email} (password re-hashed)")

    db.commit()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown events."""
    print("=" * 50)
    print("  ClaimShield AI — Starting API Gateway")
    print("=" * 50)

    # Init database
    print("\nInitializing database...")
    init_db()

    # Seed admin + plans
    print("Seeding defaults...")
    db = SessionLocal()
    try:
        seed_admin_and_plans(db)
    finally:
        db.close()

    print("\nGateway ready. All services mounted.")
    print("=" * 50)
    yield
    print("Shutting down.")


# ─── Create App ───

app = FastAPI(
    title="ClaimShield AI",
    description="Health Insurance Claims Fraud Detection — Microservices API",
    version="3.0.0",
    lifespan=lifespan,
)

# CORS
origins = [o.strip() for o in settings.ALLOWED_ORIGINS.split(",")]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins + [settings.FRONTEND_URL],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount all service routers
app.include_router(auth_router)
app.include_router(admin_router)
app.include_router(billing_router)
app.include_router(fraud_router)
app.include_router(notification_router)
app.include_router(integration_router)


@app.get("/")
async def root():
    return {
        "service": "ClaimShield AI Gateway",
        "version": "3.0.0",
        "architecture": "microservices",
        "services": ["auth", "admin", "billing", "fraud", "notification"],
        "docs": "/docs",
    }


@app.get("/health")
async def health():
    from ml.engine import detector
    return {
        "status": "healthy",
        "model_trained": detector.is_trained,
        "services": {
            "auth": "up", "admin": "up", "billing": "up",
            "fraud": "up", "notification": "up",
        },
    }
