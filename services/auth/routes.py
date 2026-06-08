"""
ClaimShield AI — Auth Service
Registration with email OTP verification, login, Google OAuth, profile.
"""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from datetime import datetime, timedelta
import uuid
import re
import random

from shared.models.database import get_db
from shared.models.models import User, Organization, Subscription, Plan
from shared.utils.auth import (
    hash_password, verify_password, create_access_token, create_refresh_token,
    get_current_user, verify_google_token, user_to_dict
)
from services.auth.email_service import send_otp_email
from shared.utils.security import validate_password_strength, check_rate_limit, sanitize_email

router = APIRouter(prefix="/api/auth", tags=["Auth Service"])

# In-memory OTP store {email: {"code": str, "expires": datetime}}
_otp_store = {}


def _slugify(name):
    return f"{re.sub(r'[^a-z0-9]+', '-', name.lower()).strip('-')}-{uuid.uuid4().hex[:6]}"


def _create_user_with_org_and_trial(
    db, email, name=None, hashed_password=None, auth_provider="email",
    google_id=None, image=None, email_verified=False
):
    user_id = str(uuid.uuid4())
    org_id = str(uuid.uuid4())
    org_name = f"{name or email.split('@')[0]}'s Organization"

    org = Organization(id=org_id, name=org_name, slug=_slugify(org_name))
    db.add(org)
    db.flush()

    user = User(
        id=user_id, email=email, name=name or email.split("@")[0],
        hashed_password=hashed_password, image=image,
        auth_provider=auth_provider, google_id=google_id,
        role="org_admin", organization_id=org_id,
        email_verified=email_verified,
    )
    db.add(user)
    db.flush()

    trial_plan = db.query(Plan).filter(Plan.code == "free_trial").first()
    sub = Subscription(
        id=str(uuid.uuid4()), organization_id=org_id,
        plan_id=trial_plan.id if trial_plan else None,
        plan_code="free_trial", status="active",
        trial_ends_at=datetime.utcnow() + timedelta(days=trial_plan.trial_days if trial_plan else 14),
        claims_limit=trial_plan.claims_limit if trial_plan else 1000,
    )
    db.add(sub)
    db.commit()
    db.refresh(user)
    return user


def _generate_otp(email, name=""):
    code = str(random.randint(100000, 999999))
    _otp_store[email] = {"code": code, "expires": datetime.utcnow() + timedelta(minutes=10)}
    send_otp_email(email, code, name)
    return code


# ─── Registration (creates user but requires OTP verification) ───

@router.post("/register")
async def register(data: dict, db: Session = Depends(get_db)):
    email = sanitize_email(data.get("email", ""))
    password = data.get("password", "")
    name = data.get("name", "").strip()[:100]

    if not email or not password:
        raise HTTPException(400, "Email and password required")

    # Strong password enforcement
    pwd_error = validate_password_strength(password)
    if pwd_error:
        raise HTTPException(400, pwd_error)

    # Rate limit registration attempts
    check_rate_limit(f"register:{email}", max_attempts=3, window_seconds=600)

    existing = db.query(User).filter(User.email == email).first()
    if existing:
        raise HTTPException(400, "Email already registered. Please sign in.")

    user = _create_user_with_org_and_trial(
        db, email=email, name=name,
        hashed_password=hash_password(password),
        email_verified=False,  # NOT verified yet
    )

    # Generate and send OTP
    _generate_otp(email, name)

    token = create_access_token({"sub": user.id, "email": user.email, "role": user.role})
    refresh = create_refresh_token({"sub": user.id})

    return {
        "access_token": token, "refresh_token": refresh,
        "token_type": "bearer", "user": user_to_dict(user),
        "requires_verification": True,
        "message": f"Verification code sent to {email}",
    }


# ─── OTP Verification ───

@router.post("/verify-otp")
async def verify_otp(data: dict, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Verify the 6-digit OTP code sent to user's email."""
    code = data.get("code", "").strip()
    if not code:
        raise HTTPException(400, "Verification code required")

    stored = _otp_store.get(user.email)

    if not stored:
        raise HTTPException(400, "No verification code found. Click 'Resend Code'.")

    if datetime.utcnow() > stored["expires"]:
        _otp_store.pop(user.email, None)
        raise HTTPException(400, "Code expired. Click 'Resend Code'.")

    if stored["code"] != code:
        raise HTTPException(400, "Invalid code. Please check your email and try again.")

    user.email_verified = True
    db.commit()
    _otp_store.pop(user.email, None)

    return {"success": True, "message": "Email verified successfully!", "user": user_to_dict(user)}


@router.post("/resend-otp")
async def resend_otp(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Resend OTP verification code."""
    _generate_otp(user.email, user.name)
    return {"success": True, "message": f"New verification code sent to {user.email}"}


# ─── Login ───

@router.post("/login")
async def login(data: dict, db: Session = Depends(get_db)):
    email = sanitize_email(data.get("email", ""))
    password = data.get("password", "")

    # Rate limit login attempts
    check_rate_limit(f"login:{email}", max_attempts=5, window_seconds=300)

    user = db.query(User).filter(User.email == email).first()
    if not user:
        raise HTTPException(401, "Invalid email or password.")
    if not user.hashed_password:
        raise HTTPException(401, "Invalid email or password.")
    if not verify_password(password, user.hashed_password):
        raise HTTPException(401, "Invalid email or password.")
    if not user.is_active:
        raise HTTPException(403, "Account deactivated.")

    user.last_login = datetime.utcnow()
    db.commit()

    token = create_access_token({"sub": user.id, "email": user.email, "role": user.role})
    refresh = create_refresh_token({"sub": user.id})

    result = {
        "access_token": token, "refresh_token": refresh,
        "token_type": "bearer", "user": user_to_dict(user),
    }

    # If email not verified, send OTP and flag it
    if not user.email_verified:
        _generate_otp(user.email, user.name)
        result["requires_verification"] = True
        result["message"] = f"Verification code sent to {email}"

    return result


# ─── Google OAuth ───

@router.post("/google")
async def google_auth(data: dict, db: Session = Depends(get_db)):
    id_token = data.get("token", "")
    if not id_token:
        raise HTTPException(400, "Google ID token required")

    google_data = await verify_google_token(id_token)
    user = db.query(User).filter(User.email == google_data["email"]).first()

    if not user:
        user = _create_user_with_org_and_trial(
            db, email=google_data["email"], name=google_data["name"],
            auth_provider="google", google_id=google_data["google_id"],
            image=google_data["image"], email_verified=True,  # Google = auto-verified
        )
    else:
        if not user.google_id:
            user.google_id = google_data["google_id"]
            user.image = user.image or google_data["image"]
        user.email_verified = True  # Google accounts are always verified
        user.last_login = datetime.utcnow()
        db.commit()

    token = create_access_token({"sub": user.id, "email": user.email, "role": user.role})
    refresh = create_refresh_token({"sub": user.id})

    return {
        "access_token": token, "refresh_token": refresh,
        "token_type": "bearer", "user": user_to_dict(user),
    }


# ─── Profile ───

@router.get("/me")
async def get_profile(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    result = user_to_dict(user)
    if user.organization_id:
        sub = db.query(Subscription).filter(Subscription.organization_id == user.organization_id).first()
        if sub:
            days_left = None
            if sub.trial_ends_at: days_left = max(0, (sub.trial_ends_at - datetime.utcnow()).days)
            elif sub.current_period_end: days_left = max(0, (sub.current_period_end - datetime.utcnow()).days)
            result["subscription"] = {
                "plan": sub.plan_code, "status": sub.status,
                "trial_ends_at": sub.trial_ends_at.isoformat() if sub.trial_ends_at else None,
                "claims_used": sub.claims_used, "claims_limit": sub.claims_limit,
                "days_left": days_left,
            }
    return result


@router.patch("/me")
async def update_profile(updates: dict, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    for key, val in updates.items():
        if key in {"name", "phone", "image"} and val is not None:
            setattr(user, key, val)
    db.commit()
    return user_to_dict(user)


# ─── Forgot Password / Reset Password ───

_reset_codes = {}

@router.post("/forgot-password")
async def forgot_password(data: dict, db: Session = Depends(get_db)):
    """Send a password reset code to the user's email."""
    email = sanitize_email(data.get("email", ""))
    check_rate_limit(f"forgot:{email}", max_attempts=3, window_seconds=600)

    user = db.query(User).filter(User.email == email).first()
    if not user:
        # Don't reveal if email exists — always return success
        return {"success": True, "message": f"If an account exists for {email}, a reset code has been sent."}

    code = str(random.randint(100000, 999999))
    _reset_codes[email] = {"code": code, "expires": datetime.utcnow() + timedelta(minutes=10), "user_id": user.id}

    from services.auth.email_service import send_reset_email
    send_reset_email(email, code, user.name)

    return {"success": True, "message": f"If an account exists for {email}, a reset code has been sent."}


@router.post("/reset-password")
async def reset_password(data: dict, db: Session = Depends(get_db)):
    """Reset password using the code sent via email."""
    email = sanitize_email(data.get("email", ""))
    code = data.get("code", "").strip()
    new_password = data.get("new_password", "")

    if not code or not new_password:
        raise HTTPException(400, "Code and new password required")

    pwd_error = validate_password_strength(new_password)
    if pwd_error:
        raise HTTPException(400, pwd_error)

    stored = _reset_codes.get(email)
    if not stored:
        raise HTTPException(400, "No reset code found. Request a new one.")
    if datetime.utcnow() > stored["expires"]:
        _reset_codes.pop(email, None)
        raise HTTPException(400, "Code expired. Request a new one.")
    if stored["code"] != code:
        raise HTTPException(400, "Invalid code.")

    user = db.query(User).filter(User.id == stored["user_id"]).first()
    if not user:
        raise HTTPException(400, "User not found")

    user.hashed_password = hash_password(new_password)
    db.commit()
    _reset_codes.pop(email, None)

    return {"success": True, "message": "Password reset successfully. You can now sign in."}
